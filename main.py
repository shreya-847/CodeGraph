#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", "node_modules", "build", "dist", ".tox", ".mypy_cache"}
SYMBOL_KINDS = ("class", "function", "method")

SCHEMA = """
CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, sha TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nodes(
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
    file TEXT, line INTEGER, doc TEXT, sig TEXT);
CREATE TABLE IF NOT EXISTS refs(
    src TEXT NOT NULL, raw TEXT NOT NULL, kind TEXT NOT NULL,
    file TEXT NOT NULL, mod TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS edges(
    src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL,
    file TEXT, conf TEXT NOT NULL DEFAULT 'exact',
    PRIMARY KEY(src, dst, kind));
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst, kind);
CREATE INDEX IF NOT EXISTS idx_nodes_file ON nodes(file);
CREATE INDEX IF NOT EXISTS idx_refs_file ON refs(file);

-- temporal layer: one full graph snapshot per tracked commit
CREATE TABLE IF NOT EXISTS snapshots(
    commit_sha TEXT PRIMARY KEY, seq INTEGER NOT NULL, ts INTEGER, subject TEXT);
CREATE TABLE IF NOT EXISTS snap_nodes(
    commit_sha TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL,
    file TEXT, line INTEGER, sig TEXT,
    PRIMARY KEY(commit_sha, id));
CREATE TABLE IF NOT EXISTS snap_edges(
    commit_sha TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL,
    kind TEXT NOT NULL, conf TEXT NOT NULL,
    PRIMARY KEY(commit_sha, src, dst, kind));
CREATE INDEX IF NOT EXISTS idx_snap_nodes_id ON snap_nodes(id);
"""


# --------------------------------------------------------------------------- #
# Extraction (pure: bytes in, nodes/refs out)
# --------------------------------------------------------------------------- #
def dotted_name(node: ast.AST) -> str | None:
    """Return 'a.b.c' for Name/Attribute chains, else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def first_line(doc: str | None) -> str | None:
    if not doc:
        return None
    return doc.strip().splitlines()[0][:200]


class Extractor(ast.NodeVisitor):
    def __init__(self, mod: str, relpath: str, is_pkg: bool):
        self.mod, self.file, self.is_pkg = mod, relpath, is_pkg
        self.nodes: list[tuple] = []     # (id, kind, name, file, line, doc, sig)
        self.contains: list[tuple] = []  # (src, dst)
        self.refs: list[tuple] = []      # (src, raw, kind)
        self.aliases: dict[str, str] = {}
        # scope entries: (node_id, qualified_name, kind)
        self.scope: list[tuple[str, str, str]] = [(f"mod:{mod}", mod, "module")]

    # -- helpers --
    def _enclosing_class(self) -> str | None:
        for _, qual, kind in reversed(self.scope):
            if kind == "class":
                return qual
        return None

    def expand(self, dotted: str) -> str:
        parts = dotted.split(".")
        if parts[0] in ("self", "cls") and len(parts) > 1:
            cls = self._enclosing_class()
            if cls:
                return ".".join([cls] + parts[1:])
        if parts[0] in self.aliases:
            parts[0] = self.aliases[parts[0]]
        return ".".join(parts)

    @staticmethod
    def _sig(node, kind: str) -> str:
        """Content fingerprint, independent of line numbers.
        Functions: whole definition. Classes: header only (bases + decorators), so a
        class is not 'modified' every time one of its methods changes."""
        if kind == "class":
            payload = "|".join(ast.dump(x) for x in node.bases + node.decorator_list)
        else:
            payload = ast.dump(node)
        return hashlib.sha1(payload.encode()).hexdigest()[:12]

    def _define(self, node, kind: str, prefix: str):
        parent_id, parent_qual, _ = self.scope[-1]
        qual = f"{parent_qual}.{node.name}"
        nid = f"{prefix}:{qual}"
        self.nodes.append((nid, kind, node.name, self.file, node.lineno,
                           first_line(ast.get_docstring(node)), self._sig(node, kind)))
        self.contains.append((parent_id, nid))
        return nid, qual

    # -- visitors --
    def visit_Import(self, node: ast.Import):
        src = self.scope[0][0]
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:
                top = a.name.split(".")[0]
                self.aliases[top] = top
            self.refs.append((src, a.name, "IMPORTS"))

    def visit_ImportFrom(self, node: ast.ImportFrom):
        src = self.scope[0][0]
        base = node.module or ""
        if node.level:
            pkg = self.mod.split(".") if self.is_pkg else self.mod.split(".")[:-1]
            keep = len(pkg) - (node.level - 1)
            pkg = pkg[:max(keep, 0)]
            base = ".".join(pkg + ([node.module] if node.module else []))
        for a in node.names:
            if a.name == "*":
                self.refs.append((src, base, "IMPORTS"))
                continue
            full = f"{base}.{a.name}" if base else a.name
            self.aliases[a.asname or a.name] = full
            self.refs.append((src, full, "IMPORTS"))

    def visit_ClassDef(self, node: ast.ClassDef):
        nid, qual = self._define(node, "class", "cls")
        for b in node.bases:
            d = dotted_name(b)
            if d:
                self.refs.append((nid, self.expand(d), "INHERITS"))
        self.scope.append((nid, qual, "class"))
        self.generic_visit(node)
        self.scope.pop()

    def _visit_func(self, node):
        in_class = self.scope[-1][2] == "class"
        nid, qual = self._define(node, "method" if in_class else "function", "fn")
        self.scope.append((nid, qual, "function"))
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = _visit_func
    visit_AsyncFunctionDef = _visit_func

    def visit_Call(self, node: ast.Call):
        d = dotted_name(node.func)
        if d:
            self.refs.append((self.scope[-1][0], self.expand(d), "CALLS"))
        self.generic_visit(node)


def module_name(rel: str, root_name: str) -> tuple[str, bool]:
    parts = list(PurePosixPath(rel).with_suffix("").parts)
    is_pkg = parts[-1] == "__init__"
    if is_pkg:
        parts.pop()
    return (".".join(parts) or root_name), is_pkg


def extract(rel: str, data: bytes, root_name: str) -> dict:
    """Parse one file. Raises SyntaxError/ValueError on unparsable input."""
    mod, is_pkg = module_name(rel, root_name)
    tree = ast.parse(data, filename=rel)
    ex = Extractor(mod, rel, is_pkg)
    ex.visit(tree)
    module_node = (f"mod:{mod}", "module", mod, rel, 1, first_line(ast.get_docstring(tree)), "")
    return {"mod": mod, "file": rel, "nodes": [module_node] + ex.nodes,
            "contains": ex.contains, "refs": ex.refs}


def resolve_refs(modules: set, symbols: list, refs) -> set:
    """Pure resolver. refs: (src, raw, kind, file, mod) -> {(src, dst, kind, file, conf)}."""
    qual: dict[str, str] = {}
    by_name: dict[str, list[str]] = {}
    for nid, name in symbols:
        qual[nid.split(":", 1)[1]] = nid
        by_name.setdefault(name, []).append(nid)

    out = set()
    for src, raw, kind, file, mod in refs:
        if kind == "IMPORTS":
            parts, dst = raw.split("."), None
            while parts:
                cand = ".".join(parts)
                if cand in modules:
                    dst = "mod:" + cand
                    break
                parts.pop()
            out.add((src, dst or "ext:" + raw, kind, file, "exact" if dst else "external"))
            continue
        dst = qual.get(raw) or qual.get(f"{mod}.{raw}")
        conf = "exact"
        if not dst:
            cands = by_name.get(raw.rsplit(".", 1)[-1], [])
            if len(cands) == 1:
                dst, conf = cands[0], "name"
            else:
                dst, conf = "ext:" + raw, "external"
        out.add((src, dst, kind, file, conf))
    return out


def iter_python_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for f in sorted(filenames):
            if f.endswith(".py"):
                yield Path(dirpath) / f


# --------------------------------------------------------------------------- #
# Working-tree persistence
# --------------------------------------------------------------------------- #
NODE_INSERT = "INSERT OR REPLACE INTO nodes(id,kind,name,file,line,doc,sig) VALUES (?,?,?,?,?,?,?)"


def connect(db_path: str) -> sqlite3.Connection:
    db = sqlite3.connect(db_path)
    db.executescript(SCHEMA)
    cols = {r[1] for r in db.execute("PRAGMA table_info(nodes)")}
    if "sig" not in cols:  # database created by an older version
        db.execute("ALTER TABLE nodes ADD COLUMN sig TEXT")
    return db


def purge_file(db: sqlite3.Connection, rel: str) -> None:
    for table in ("nodes", "edges", "refs"):
        db.execute(f"DELETE FROM {table} WHERE file=?", (rel,))
    db.execute("DELETE FROM files WHERE path=?", (rel,))


def index(db: sqlite3.Connection, root_arg: str) -> None:
    root = Path(root_arg).resolve()
    seen, changed, skipped = set(), 0, 0
    for path in iter_python_files(root):
        rel = path.relative_to(root).as_posix()
        seen.add(rel)
        data = path.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        row = db.execute("SELECT sha FROM files WHERE path=?", (rel,)).fetchone()
        if row and row[0] == sha:
            skipped += 1
            continue
        purge_file(db, rel)
        try:
            ex = extract(rel, data, root.name)
        except (SyntaxError, ValueError) as e:
            print(f"warning: skipping {rel}: {e}", file=sys.stderr)
            db.execute("INSERT OR REPLACE INTO files VALUES (?,?)", (rel, sha))
            continue
        db.executemany(NODE_INSERT, ex["nodes"])
        db.executemany("INSERT OR IGNORE INTO edges(src,dst,kind,file,conf) VALUES (?,?,'CONTAINS',?, 'exact')",
                       [(s, d, rel) for s, d in ex["contains"]])
        db.executemany("INSERT INTO refs VALUES (?,?,?,?,?)",
                       [(s, raw, k, rel, ex["mod"]) for s, raw, k in ex["refs"]])
        db.execute("INSERT OR REPLACE INTO files VALUES (?,?)", (rel, sha))
        changed += 1

    removed = [r[0] for r in db.execute("SELECT path FROM files") if r[0] not in seen]
    for rel in removed:
        purge_file(db, rel)

    resolve(db)
    db.commit()
    print(f"indexed {changed} changed, {skipped} unchanged, {len(removed)} removed")


def resolve(db: sqlite3.Connection) -> None:
    """Rebuild IMPORTS / INHERITS / CALLS edges from raw references."""
    db.execute("DELETE FROM edges WHERE kind != 'CONTAINS'")
    modules = {r[0][4:] for r in db.execute("SELECT id FROM nodes WHERE kind='module'")}
    symbols = db.execute(
        f"SELECT id, name FROM nodes WHERE kind IN ({','.join('?' * len(SYMBOL_KINDS))})",
        SYMBOL_KINDS).fetchall()
    refs = db.execute("SELECT src, raw, kind, file, mod FROM refs").fetchall()
    db.executemany("INSERT OR IGNORE INTO edges(src,dst,kind,file,conf) VALUES (?,?,?,?,?)",
                   resolve_refs(modules, symbols, refs))


# --------------------------------------------------------------------------- #
# Working-tree queries
# --------------------------------------------------------------------------- #
def match_nodes(db, name: str):
    return db.execute(
        "SELECT id, kind, file, line FROM nodes WHERE id=? OR id LIKE ? OR id LIKE ? ORDER BY id",
        (name, f"%:{name}", f"%.{name}")).fetchall()


def cmd_stats(db):
    print("nodes:")
    for kind, n in db.execute("SELECT kind, COUNT(*) FROM nodes GROUP BY kind ORDER BY 2 DESC"):
        print(f"  {kind:<10} {n}")
    print("edges:")
    for kind, conf, n in db.execute(
            "SELECT kind, conf, COUNT(*) FROM edges GROUP BY kind, conf ORDER BY kind, conf"):
        print(f"  {kind:<9} {conf:<9} {n}")
    snaps = db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    if snaps:
        print(f"tracked commits: {snaps}")


def cmd_find(db, name):
    rows = match_nodes(db, name)
    for nid, kind, file, line in rows:
        print(f"{nid}  [{kind}]  {file}:{line}")
    if not rows:
        print("no match")


def neighbours(db, name, direction: str, edge_kind: str):
    rows = match_nodes(db, name)
    if not rows:
        print("no match")
        return
    col_a, col_b = ("dst", "src") if direction == "in" else ("src", "dst")
    for nid, *_ in rows:
        print(nid)
        found = db.execute(
            f"SELECT {col_b}, conf FROM edges WHERE {col_a}=? AND kind=? ORDER BY {col_b}",
            (nid, edge_kind)).fetchall()
        for other, conf in found:
            print(f"  {other}  ({conf})")
        if not found:
            print("  (none)")


def cmd_impact(db, name, depth):
    """Transitive callers: what could break if this changes."""
    rows = match_nodes(db, name)
    if not rows:
        print("no match")
        return
    for nid, *_ in rows:
        print(nid)
        seen, frontier = {nid}, [nid]
        for level in range(1, depth + 1):
            nxt = []
            for cur in frontier:
                for (src,) in db.execute(
                        "SELECT src FROM edges WHERE dst=? AND kind='CALLS'", (cur,)):
                    if src not in seen:
                        seen.add(src)
                        nxt.append(src)
                        print(f"{'  ' * level}{src}")
            frontier = nxt
            if not frontier:
                break


def cmd_export(db, fmt, out_path):
    nodes = db.execute("SELECT id, kind, name FROM nodes").fetchall()
    edges = db.execute("SELECT src, dst, kind, conf FROM edges").fetchall()
    known = {n[0] for n in nodes}
    external = sorted({e[1] for e in edges if e[1] not in known})
    if fmt == "json":
        text = json.dumps({
            "nodes": [{"id": i, "kind": k, "name": n} for i, k, n in nodes]
                     + [{"id": i, "kind": "external", "name": i[4:]} for i in external],
            "edges": [{"src": s, "dst": d, "kind": k, "conf": c} for s, d, k, c in edges],
        }, indent=2)
    else:
        shape = {"module": "folder", "class": "box", "function": "ellipse",
                 "method": "ellipse", "external": "plaintext"}
        esc = lambda s: s.replace('"', '\\"')
        lines = ["digraph codegraph {", "  rankdir=LR;"]
        lines += [f'  "{esc(i)}" [label="{esc(n)}", shape={shape[k]}];' for i, k, n in nodes]
        lines += [f'  "{esc(i)}" [label="{esc(i[4:])}", shape=plaintext];' for i in external]
        lines += [f'  "{esc(s)}" -> "{esc(d)}" [label="{k}"'
                  f'{", style=dashed" if c != "exact" else ""}];' for s, d, k, c in edges if k != "CONTAINS"]
        lines.append("}")
        text = "\n".join(lines)
    if out_path:
        Path(out_path).write_text(text)
        print(f"wrote {out_path}")
    else:
        print(text)


# --------------------------------------------------------------------------- #
# Temporal layer: Git history -> per-commit snapshots
# --------------------------------------------------------------------------- #
def git(repo: str, *args: str) -> bytes:
    try:
        r = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True)
    except FileNotFoundError:
        sys.exit("error: git is not installed or not on PATH")
    except subprocess.CalledProcessError as e:
        sys.exit(f"error: git {' '.join(args)} failed: {e.stderr.decode(errors='replace').strip()}")
    return r.stdout


def list_py_blobs(repo: str, commit: str, subdir: str):
    """Yield (path relative to subdir, blob sha) for every .py file in a commit."""
    args = ["ls-tree", "-r", "-z", commit]
    if subdir:
        args += ["--", subdir]
    out = git(repo, *args).decode(errors="replace")
    for ent in out.split("\0"):
        if not ent:
            continue
        meta, path = ent.split("\t", 1)
        _mode, typ, sha = meta.split()
        if typ != "blob" or not path.endswith(".py"):
            continue
        rel = PurePosixPath(path)
        if subdir:
            try:
                rel = rel.relative_to(PurePosixPath(subdir))
            except ValueError:
                continue
        if any(p in SKIP_DIRS for p in rel.parts[:-1]):
            continue
        yield rel.as_posix(), sha


def read_blobs(repo: str, shas: list[str]) -> dict[str, bytes]:
    if not shas:
        return {}
    p = subprocess.run(["git", "-C", repo, "cat-file", "--batch"],
                       input=("\n".join(shas) + "\n").encode(), capture_output=True, check=True)
    buf, pos, out = p.stdout, 0, {}
    for _ in shas:
        nl = buf.index(b"\n", pos)
        header = buf[pos:nl].split()
        pos = nl + 1
        if len(header) >= 3 and header[1] == b"blob":
            size = int(header[2])
            out[header[0].decode()] = buf[pos:pos + size]
            pos += size + 1
    return out


def build_snapshot_graph(extracts: list[dict]):
    """Combine per-file extractions into one graph: (nodes, edges)."""
    nodes: dict[str, tuple] = {}
    edges: dict[tuple, str] = {}
    modules, refs = set(), []
    for ex in extracts:
        modules.add(ex["mod"])
        for n in ex["nodes"]:
            nodes[n[0]] = n
        for s, d in ex["contains"]:
            edges[(s, d, "CONTAINS")] = "exact"
        refs += [(s, raw, k, ex["file"], ex["mod"]) for s, raw, k in ex["refs"]]
    symbols = [(n[0], n[2]) for n in nodes.values() if n[1] in SYMBOL_KINDS]
    for s, d, k, _f, conf in resolve_refs(modules, symbols, refs):
        edges.setdefault((s, d, k), conf)
    return nodes, edges


def cmd_track(db, repo, rev, max_commits, subdir):
    out = git(repo, "log", "--first-parent", "-n", str(max_commits),
              "--format=%H%x1f%ct%x1f%s", rev).decode(errors="replace")
    commits = [line.split("\x1f", 2) for line in out.splitlines() if line]
    commits.reverse()  # oldest first
    done = {r[0] for r in db.execute("SELECT commit_sha FROM snapshots")}
    seq = db.execute("SELECT COALESCE(MAX(seq), -1) FROM snapshots").fetchone()[0]
    root_name = PurePosixPath(subdir).name if subdir else Path(repo).resolve().name
    cache: dict[tuple, dict | None] = {}  # (path, blob sha) -> extraction; unchanged files are parsed once
    added = 0
    for sha, ts, subject in commits:
        if sha in done:
            continue
        entries = list(list_py_blobs(repo, sha, subdir))
        missing = sorted({b for rel, b in entries if (rel, b) not in cache})
        blobs = read_blobs(repo, missing)
        for rel, b in entries:
            if (rel, b) not in cache:
                try:
                    cache[(rel, b)] = extract(rel, blobs[b], root_name)
                except (SyntaxError, ValueError, KeyError):
                    cache[(rel, b)] = None  # unparsable at this commit; skipped
        nodes, edges = build_snapshot_graph([cache[(rel, b)] for rel, b in entries if cache[(rel, b)]])
        seq += 1
        db.execute("INSERT INTO snapshots VALUES (?,?,?,?)", (sha, seq, int(ts), subject))
        db.executemany("INSERT INTO snap_nodes VALUES (?,?,?,?,?,?)",
                       [(sha, n[0], n[1], n[3], n[4], n[6]) for n in nodes.values()])
        db.executemany("INSERT INTO snap_edges VALUES (?,?,?,?,?)",
                       [(sha, s, d, k, c) for (s, d, k), c in edges.items()])
        db.commit()
        added += 1
        print(f"  #{seq:<4} {sha[:8]}  {len(nodes):>4} nodes {len(edges):>5} edges  {subject[:55]}")
    print(f"tracked {added} new commits ({len(done)} already stored)")


def resolve_snapshot(db, ref: str) -> str:
    shas = [r[0] for r in db.execute("SELECT commit_sha FROM snapshots ORDER BY seq")]
    if not shas:
        sys.exit("error: no snapshots yet; run `track` first")
    r = ref.strip()
    if r.upper() == "ROOT":
        return shas[0]
    if r.upper().startswith("HEAD"):
        rest = r[4:]
        try:
            n = int(rest[1:] or 1) if rest.startswith("~") else (0 if not rest else None)
        except ValueError:
            n = None
        if n is None or n >= len(shas):
            sys.exit(f"error: bad or out-of-range reference {ref!r} ({len(shas)} snapshots)")
        return shas[-1 - n]
    matches = [s for s in shas if s.startswith(r)]
    if len(matches) != 1:
        sys.exit(f"error: {ref!r} matches {len(matches)} tracked commits")
    return matches[0]


def load_state(db, sha: str):
    nodes = {i: (k, f, l, s) for i, k, f, l, s in db.execute(
        "SELECT id, kind, file, line, sig FROM snap_nodes WHERE commit_sha=?", (sha,))}
    edges = {(s, d, k): c for s, d, k, c in db.execute(
        "SELECT src, dst, kind, conf FROM snap_edges WHERE commit_sha=?", (sha,))}
    return nodes, edges


def fmt_date(ts) -> str:
    return datetime.fromtimestamp(ts or 0, timezone.utc).strftime("%Y-%m-%d")


def cmd_log(db):
    rows = db.execute("""SELECT s.seq, s.commit_sha, s.ts, s.subject,
        (SELECT COUNT(*) FROM snap_nodes n WHERE n.commit_sha = s.commit_sha),
        (SELECT COUNT(*) FROM snap_edges e WHERE e.commit_sha = s.commit_sha)
        FROM snapshots s ORDER BY s.seq""").fetchall()
    if not rows:
        print("no snapshots; run `track` first")
    for seq, sha, ts, subject, n, e in rows:
        print(f"#{seq:<4} {sha[:8]}  {fmt_date(ts)}  {n:>4} nodes {e:>5} edges  {subject[:50]}")


def cmd_diff(db, a, b, all_calls):
    sa, sb = resolve_snapshot(db, a), resolve_snapshot(db, b)
    na, ea = load_state(db, sa)
    nb, eb = load_state(db, sb)
    print(f"diff {sa[:8]} -> {sb[:8]}")

    added = sorted(set(nb) - set(na))
    removed = sorted(set(na) - set(nb))
    modified = sorted(i for i in set(na) & set(nb) if na[i][3] != nb[i][3])
    print(f"\nsymbols: +{len(added)} added, -{len(removed)} removed, ~{len(modified)} modified")
    for sym, tag in ((added, "+"), (removed, "-"), (modified, "~")):
        for i in sym:
            print(f"  {tag} {i}")

    def edge_changes(kind, keep=lambda c: True):
        add = sorted(k for k in set(eb) - set(ea) if k[2] == kind and keep(eb[k]))
        rem = sorted(k for k in set(ea) - set(eb) if k[2] == kind and keep(ea[k]))
        return add, rem

    # dependency changes: imports
    add, rem = edge_changes("IMPORTS")
    ext_before = {d for (_s, d, k) in ea if k == "IMPORTS" and d.startswith("ext:")}
    ext_after = {d for (_s, d, k) in eb if k == "IMPORTS" and d.startswith("ext:")}
    print(f"\ndependencies: +{len(add)} import edges, -{len(rem)} import edges")
    for _s, d in sorted({(s, d) for s, d, _ in add}):
        print(f"  + {_s} imports {d}")
    for _s, d in sorted({(s, d) for s, d, _ in rem}):
        print(f"  - {_s} imports {d}")
    for d in sorted(ext_after - ext_before):
        print(f"  new external dependency: {d[4:]}")
    for d in sorted(ext_before - ext_after):
        print(f"  dropped external dependency: {d[4:]}")

    # inheritance
    add, rem = edge_changes("INHERITS")
    if add or rem:
        print("\ninheritance:")
        for s, d, _ in add:
            print(f"  + {s} extends {d}")
        for s, d, _ in rem:
            print(f"  - {s} no longer extends {d}")

    # calls (external callees such as print/len are hidden unless --all-calls)
    keep = (lambda c: True) if all_calls else (lambda c: c != "external")
    add, rem = edge_changes("CALLS", keep)
    print(f"\ncalls: +{len(add)} new, -{len(rem)} removed" + ("" if all_calls else "  (external callees hidden)"))
    for s, d, _ in add:
        print(f"  + {s} -> {d}")
    for s, d, _ in rem:
        print(f"  - {s} -> {d}")


def cmd_history(db, name):
    ids = [r[0] for r in db.execute(
        "SELECT DISTINCT id FROM snap_nodes WHERE id=? OR id LIKE ? OR id LIKE ? ORDER BY id",
        (name, f"%:{name}", f"%.{name}"))]
    if not ids:
        print("no match in tracked history")
        return
    snaps = db.execute("SELECT seq, commit_sha, ts, subject FROM snapshots ORDER BY seq").fetchall()
    for nid in ids:
        sigs = dict(db.execute("SELECT commit_sha, sig FROM snap_nodes WHERE id=?", (nid,)))
        print(nid)
        prev = None
        for idx, (_seq, sha, ts, subject) in enumerate(snaps):
            cur = sigs.get(sha)
            ev = None
            if prev is None and cur is not None:
                ev = "PRESENT" if idx == 0 else "ADDED"
            elif prev is not None and cur is None:
                ev = "REMOVED"
            elif cur != prev:
                ev = "MODIFIED"
            if ev:
                print(f"  {ev:<9} {sha[:8]}  {fmt_date(ts)}  {subject[:55]}")
            prev = cur


def cmd_impact_diff(db, a, b, depth):
    """Which symbols could be affected by what changed between two commits?"""
    sa, sb = resolve_snapshot(db, a), resolve_snapshot(db, b)
    na, ea = load_state(db, sa)
    nb, eb = load_state(db, sb)

    def reverse_calls(edges):
        adj: dict[str, set] = {}
        for (s, d, k) in edges:
            if k == "CALLS":
                adj.setdefault(d, set()).add(s)
        return adj

    adj_a, adj_b = reverse_calls(ea), reverse_calls(eb)
    modified = sorted(i for i in set(na) & set(nb) if na[i][3] != nb[i][3] and nb[i][0] != "module")
    removed = sorted(i for i in set(na) - set(nb) if na[i][0] != "module")
    changed = set(modified) | set(removed)

    def callers(adj, start):
        seen, frontier, res = {start}, [start], []
        for level in range(1, depth + 1):
            nxt = []
            for cur in frontier:
                for c in sorted(adj.get(cur, ())):
                    if c not in seen:
                        seen.add(c)
                        nxt.append(c)
                        res.append((level, c))
            frontier = nxt
            if not frontier:
                break
        return res

    print(f"impact {sa[:8]} -> {sb[:8]}  (depth {depth})")
    affected: set[str] = set()
    for tag, syms, adj in (("MODIFIED", modified, adj_b), ("REMOVED", removed, adj_a)):
        for sym in syms:
            res = callers(adj, sym)
            print(f"\n{tag} {sym}" + ("   (callers shown from the older graph: may now be broken)"
                                      if tag == "REMOVED" else ""))
            for level, c in res:
                mark = "  (also changed)" if c in changed else ""
                print(f"  {'  ' * (level - 1)}{c}{mark}")
                if c not in changed:
                    affected.add(c)
            if not res:
                print("  (no callers)")
    if not changed:
        print("\nno modified or removed symbols between these commits")
    print(f"\nsummary: {len(changed)} changed symbols -> {len(affected)} other symbols potentially affected")


# --------------------------------------------------------------------------- #
def main(argv=None):
    p = argparse.ArgumentParser(description="Source code -> persistent, time-aware knowledge graph")
    p.add_argument("--db", default=".codegraph.db", help="SQLite file (default: .codegraph.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("index", help="index or update a source tree"); s.add_argument("root")
    sub.add_parser("stats", help="counts of nodes and edges")
    for name, h in (("find", "locate a symbol"), ("callers", "who calls this"),
                    ("callees", "what this calls"), ("inherits", "subclasses of a class")):
        s = sub.add_parser(name, help=h); s.add_argument("name")
    s = sub.add_parser("impact", help="transitive callers (working tree)")
    s.add_argument("name"); s.add_argument("--depth", type=int, default=3)
    s = sub.add_parser("export", help="dump the working-tree graph as dot or json")
    s.add_argument("--format", choices=["dot", "json"], default="dot"); s.add_argument("--out")

    s = sub.add_parser("track", help="snapshot the graph at each commit of a Git repository")
    s.add_argument("repo"); s.add_argument("--rev", default="HEAD")
    s.add_argument("--max", type=int, default=200, help="most recent N commits (default 200)")
    s.add_argument("--subdir", default="", help="only index this directory of the repo")
    sub.add_parser("log", help="list tracked commits")
    s = sub.add_parser("diff", help="structural diff between two tracked commits")
    s.add_argument("a"); s.add_argument("b")
    s.add_argument("--all-calls", action="store_true", help="include calls to external functions")
    s = sub.add_parser("history", help="when a symbol was added, modified or removed")
    s.add_argument("name")
    s = sub.add_parser("impact-diff", help="symbols potentially affected by changes between two commits")
    s.add_argument("a"); s.add_argument("b"); s.add_argument("--depth", type=int, default=3)
    a = p.parse_args(argv)

    db = connect(a.db)
    if a.cmd == "index": index(db, a.root)
    elif a.cmd == "stats": cmd_stats(db)
    elif a.cmd == "find": cmd_find(db, a.name)
    elif a.cmd == "callers": neighbours(db, a.name, "in", "CALLS")
    elif a.cmd == "callees": neighbours(db, a.name, "out", "CALLS")
    elif a.cmd == "inherits": neighbours(db, a.name, "in", "INHERITS")
    elif a.cmd == "impact": cmd_impact(db, a.name, a.depth)
    elif a.cmd == "export": cmd_export(db, a.format, a.out)
    elif a.cmd == "track": cmd_track(db, a.repo, a.rev, a.max, a.subdir)
    elif a.cmd == "log": cmd_log(db)
    elif a.cmd == "diff": cmd_diff(db, a.a, a.b, a.all_calls)
    elif a.cmd == "history": cmd_history(db, a.name)
    elif a.cmd == "impact-diff": cmd_impact_diff(db, a.a, a.b, a.depth)


if __name__ == "__main__":
    main()
