# CodeGraph

**A Temporal Knowledge Graph for understanding Python codebases and tracking how they evolve.**

CodeGraph transforms a Python project into a persistent knowledge graph, mapping its internal structure, dependencies, and execution relationships. By combining static code analysis with Git history, it lets developers explore not only how a codebase is organized today, but also how its architecture and dependencies have changed over time.

## Key Features

### Code Structure and Dependency Mapping
- Extracts modules, classes, functions, and methods from Python projects.
- Maps structural relationships (`CONTAINS`), imports (`IMPORTS`), inheritance (`INHERITS`), and function calls (`CALLS`).
- Assigns call-resolution confidence labels (`exact`, `name`, `external`) to distinguish different levels of relationship certainty.

### Code Navigation and Impact Analysis
- Find symbols and locate their definitions across a project.
- Explore callers, callees, and class inheritance hierarchies.
- Trace transitive dependencies to identify the potential impact of changing a function or class.
- Control dependency traversal using configurable depth.

### Git-Aware Code Evolution
- Builds historical graph snapshots from Git commits.
- Explore commit-level structural changes and dependency evolution.
- Track when symbols are introduced, modified, or removed.
- Compare code relationships across commits and investigate the impact of changes over time.

### Graph Export
- Export the knowledge graph as **DOT** for visualization.
- Export graph data as **JSON** for programmatic analysis and integration with other tools.

## Usage

### 1. Index a Python Project

Build the knowledge graph from the current project:

```bash
python codegraph.py index path/to/project
```

### 2. Explore the Codebase

Inspect project statistics and search for symbols:

```bash
python codegraph.py stats
python codegraph.py find Parser
```

Explore function dependencies and class hierarchies:

```bash
python codegraph.py callers resolve
python codegraph.py callees index
python codegraph.py inherits BaseModel
```

### 3. Analyze Change Impact

Trace the dependencies of a symbol to understand which parts of the codebase may be affected by a change:

```bash
python codegraph.py impact resolve --depth 4
```

### 4. Export the Knowledge Graph

Generate graph representations for visualization or further analysis:

```bash
python codegraph.py export --format dot --out graph.dot
python codegraph.py export --format json --out graph.json
```
