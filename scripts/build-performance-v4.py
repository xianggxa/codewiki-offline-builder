import os, sys, pathlib, subprocess, tempfile, shutil, json, re
root = pathlib.Path(os.environ["PORTABLE"])
site = root / "python" / "Lib" / "site-packages"
work = pathlib.Path(tempfile.mkdtemp())
out = pathlib.Path.cwd() / "output"
out.mkdir()
git = str(root / "git" / "cmd" / "git.exe")
v2 = pathlib.Path.cwd() / "v2" / "codewiki-python27-v2.patch"
rel = pathlib.Path("codewiki/src/be/dependency_analyzer")
llm = pathlib.Path("codewiki/src/be/llm_services.py")
retry_path = llm.with_name("resilient_http.py")
checkpoint_path = rel / "checkpoint.py"
analyzer = rel / "analyzers/python.py"
security = rel / "utils/security.py"
graph = rel / "analysis/call_graph_analyzer.py"
helper_path = rel / "analyzers/python27_compat.py"
parser = rel / "ast_parser.py"
builder = rel / "dependency_graphs_builder.py"
generate = pathlib.Path("codewiki/cli/commands/generate.py")
topo = rel / "topo_sort.py"
scope = pathlib.Path("codewiki/src/be/module_scope.py")
cluster = pathlib.Path("codewiki/src/be/cluster_modules.py")
files = (llm, analyzer, security, graph, parser, builder, generate, topo, scope, cluster)
def run(*args):
    return subprocess.check_output([git, *args], cwd=work)
def commit(name):
    run("add", ".")
    run("-c", "user.name=CodeWiki", "-c", "user.email=patch@example.invalid", "commit", "-qm", name)
    return run("rev-parse", "HEAD").decode().strip()
for path in files:
    (work / path).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(site / path, work / path)
run("init", "-q")
run("config", "core.autocrlf", "false")
base = commit("original")
run("apply", "--check", str(v2))
run("apply", str(v2))
v2_head = commit("v2")
v3_patch = pathlib.Path.cwd() / "v3" / "codewiki-v2-to-v3.patch"
run("apply", "--check", str(v3_patch))
run("apply", str(v3_patch))
v3_head = commit("v3")
def edit(path, old, new, count=1):
    p = work / path
    raw = p.read_bytes()
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    old, new = [s.encode().replace(b"\n", eol) for s in (old,new)]
    if raw.count(old) != count:
        raise RuntimeError(f"Expected {count} anchors in {path}, found {raw.count(old)}: {old!r}")
    p.write_bytes(raw.replace(old,new))


# 1. Preserve the original first-name fallback (including collisions and duplicate IDs).
edit(parser, "        processed_relationships = 0\n        for rel_dict in relationships:", """        logger.info("Component mapping: %d components, %d relationships", len(self.components), len(relationships))
        name_index = {}
        for comp_id, comp_node in self.components.items():
            name_index.setdefault(comp_node.name, comp_id)
        processed_relationships = 0
        for index, rel_dict in enumerate(relationships, 1):
            if index % 100000 == 0:
                logger.info("Dependency relationships: %d/%d processed, %d linked",
                            index, len(relationships), processed_relationships)""")
edit(parser, """                for comp_id, comp_node in self.components.items():
                    if comp_node.name == callee_id:
                        callee_component_id = comp_id
                        break""", """                callee_component_id = name_index.get(callee_id)""")
edit(parser, "        for func_dict in functions:\n", """        logger.info("Building components: %d nodes", len(functions))
        for index, func_dict in enumerate(functions, 1):
            if index % 50000 == 0:
                logger.info("Building components: %d/%d", index, len(functions))
""")
edit(parser, '        self._retain_symbol_free_files(call_graph_result.get("source_files", []))', '''        logger.info("Retaining source files without indexed symbols")
        self._retain_symbol_free_files(call_graph_result.get("source_files", []))
        logger.info("Component assembly complete: %d components", len(self.components))''')
# 2. Reuse a set of dotted segment runs; matches the old substring boundary rule.
edit(analyzer, "def is_project_import(target: str, project_modules: Set[str]) -> bool:\n    return any(_dotted_contains(module, target) for module in project_modules)", """class ProjectModuleIndex(set):
    def __init__(self, modules):
        super().__init__(modules)
        self._segments = set()
        for module in self:
            parts = module.split(".")
            for start in range(len(parts)):
                for end in range(start + 1, len(parts) + 1):
                    self._segments.add(".".join(parts[start:end]))

    def contains_import(self, target):
        return target in self._segments


def is_project_import(target: str, project_modules: Set[str]) -> bool:
    if isinstance(project_modules, ProjectModuleIndex):
        return project_modules.contains_import(target)
    return any(_dotted_contains(module, target) for module in project_modules)""")
edit(graph, "self._python_project_modules = self._collect_python_modules(code_files)", """from codewiki.src.be.dependency_analyzer.analyzers.python import ProjectModuleIndex
        self._python_project_modules = ProjectModuleIndex(self._collect_python_modules(code_files))""")
# Index membership is unnecessary once each node supplies a unique set of keys.
edit(graph, """            if key and func_id not in index[key]:
                index[key].append(func_id)""", """            if key:
                index[key].append(func_id)""")
edit(graph, """            exact_keys = [
                func_id,
                func_info.component_id,
                func_info.qualified_name,
                func_info.name,
            ]""", """            exact_keys = {
                func_id,
                func_info.component_id,
                func_info.qualified_name,
                func_info.name,
            }""")
edit(graph, """                for name in names:
                    add(target["simple"], name, func_id)
                    if name and "." in name:
                        add(target["simple"], name.split(".")[-1], func_id)""", """                simple_keys = names | {name.split(".")[-1] for name in names if name and "." in name}
                for name in simple_keys:
                    add(target["simple"], name, func_id)""")
# The documentation parser does not consume Cytoscape visualization.
edit(graph, "self.python_checkpoint = None", "self.python_checkpoint = None\n        self.include_visualization = True")
edit(graph, 'viz_data = self._generate_visualization_data()', 'viz_data = self._generate_visualization_data() if self.include_visualization else {}')
edit(parser, "self.analysis_service = AnalysisService()", "self.analysis_service = AnalysisService()\n        self.analysis_service.call_graph_analyzer.include_visualization = False")
edit(graph, '        indexes = self._build_resolution_indexes()', '''        logger.info("Indexing %d call graph nodes", len(self.functions))
        indexes = self._build_resolution_indexes()
        logger.info("Resolving %d call graph edges", len(self.call_relationships))''')
edit(graph, "        for relationship in self.call_relationships:\n            if relationship.is_resolved", '''        for index, relationship in enumerate(self.call_relationships, 1):
            if index % 100000 == 0:
                logger.info("Call graph resolution: %d/%d", index, len(self.call_relationships))
            if relationship.is_resolved''')
# 3. Replace recursion with explicit DFS frames, preserving Tarjan visitation order.
def replace_function(path, name, next_name, body):
    p = work / path
    raw = p.read_bytes()
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    start = raw.index(("def " + name + "(").encode())
    end = raw.index(("def " + next_name + "(").encode(), start)
    p.write_bytes(raw[:start] + body.rstrip().encode().replace(b"\n", eol) + eol*3 + raw[end:])
replace_function(topo, "detect_cycles", "resolve_cycles", '''def detect_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Iterative Tarjan SCC: linear graph traversal without recursion limits."""
    index = {}
    lowlink = {}
    onstack = set()
    stack = []
    result = []
    def enter(node):
        index[node] = lowlink[node] = len(index)
        stack.append(node)
        onstack.add(node)
        return node, iter(graph.get(node, set()))
    for root in graph:
        if root in index:
            continue
        frames = [enter(root)]
        while frames:
            node, edges = frames[-1]
            try:
                successor = next(edges)
            except StopIteration:
                frames.pop()
                if lowlink[node] == index[node]:
                    scc = []
                    while True:
                        member = stack.pop()
                        onstack.remove(member)
                        scc.append(member)
                        if member == node:
                            break
                    if len(scc) > 1:
                        result.append(scc)
                if frames:
                    parent = frames[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[node])
                continue
            if successor not in index:
                frames.append(enter(successor))
            elif successor in onstack:
                lowlink[node] = min(lowlink[node], index[successor])
    return result''')
replace_function(topo, "topological_sort", "dependency_first_dfs", '''def topological_sort(graph: dict[str, set[str]]) -> list[str]:
    """Dependency-first Kahn traversal with reverse adjacency, O(V+E)."""
    acyclic_graph = resolve_cycles(graph)
    pending = {node: 0 for node in acyclic_graph}
    dependents = {node: [] for node in acyclic_graph}
    for node, deps in acyclic_graph.items():
        for dep in deps:
            if dep in pending:
                pending[node] += 1
                dependents[dep].append(node)
    queue = deque(node for node in acyclic_graph if not pending[node])
    result = []
    while queue:
        node = queue.popleft()
        result.append(node)
        for dependent in dependents[node]:
            pending[dependent] -= 1
            if pending[dependent] == 0:
                queue.append(dependent)
    if len(result) != len(acyclic_graph):
        logger.warning("Topological sort failed: graph has cycles that weren't resolved")
        return list(acyclic_graph.keys())
    return result''')
edit(topo, """    def dfs(node):
        if node in visited:
            return
        visited.add(node)

        # Visit all dependencies first
        for dep in sorted(acyclic_graph.get(node, set())):
            dfs(dep)

        # Add this node to the result after all its dependencies
        result.append(node)""", """    def dfs(node):
        if node in visited:
            return
        visited.add(node)
        frames = [(node, iter(sorted(acyclic_graph.get(node, set()))))]
        while frames:
            current, children = frames[-1]
            try:
                dep = next(children)
            except StopIteration:
                frames.pop()
                result.append(current)
                continue
            if dep not in visited:
                visited.add(dep)
                frames.append((dep, iter(sorted(acyclic_graph.get(dep, set())))))""")
# 4. Keep export API compatible for callers that require the full dict.
edit(parser, "def save_dependency_graph(self, output_path: str):", "def save_dependency_graph(self, output_path: str, return_result=True):")
edit(parser, """        result = {}
        for component_id, component in self.components.items():
            component_dict = component.model_dump()
            if "depends_on" in component_dict and isinstance(component_dict["depends_on"], set):
                component_dict["depends_on"] = list(component_dict["depends_on"])
            result[component_id] = component_dict""", """        result = {} if return_result else None
        logger.info("Writing dependency graph: %d components", len(self.components))""")
edit(parser, '                json.dump(result, f, indent=2, ensure_ascii=False)', '''                f.write("{")
                for index, (component_id, component) in enumerate(self.components.items(), 1):
                    if index > 1:
                        f.write(",")
                    component_dict = component.model_dump(mode="json")
                    if result is not None:
                        result[component_id] = component_dict
                    f.write("\\n")
                    json.dump(component_id, f, ensure_ascii=False)
                    f.write(":")
                    json.dump(component_dict, f, ensure_ascii=False, separators=(",", ":"))
                    if index % 50000 == 0:
                        logger.info("Dependency graph export: %d/%d", index, len(self.components))
                f.write("\\n}")''')
edit(builder, "parser.save_dependency_graph(dependency_graph_path)", "parser.save_dependency_graph(dependency_graph_path, return_result=False)")
edit(builder, "graph = build_graph_from_components(components)", '''logger.info("Building graph adjacency: %d components", len(components))
        graph = build_graph_from_components(components)
        logger.info("Graph adjacency complete; detecting cycles and selecting leaves")''')
edit(builder, "leaf_nodes = get_leaf_nodes(graph, components)", '''leaf_nodes = get_leaf_nodes(graph, components)
        logger.info("Leaf selection complete: %d candidates", len(leaf_nodes))''')
# 5. Tokenize each source at most once per stable documentation snapshot.
# The private index is held by the returned dictionary, not global state.
edit(scope, "def file_token_counts(components: dict[str, Node]) -> dict[str, int]:", """class IndexedComponents(dict):
    \"\"\"Stable analysis snapshot: lazy per-file token totals for clustering.\"\"\"
    def __init__(self, components):
        super().__init__(components)
        self._by_file = None
        self._totals = {}

    def _invalidate(self):
        self._by_file = None
        self._totals.clear()

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self._invalidate()

    def __delitem__(self, key):
        super().__delitem__(key)
        self._invalidate()

    def clear(self):
        super().clear()
        self._invalidate()

    def pop(self, *args):
        value = super().pop(*args)
        self._invalidate()
        return value

    def popitem(self):
        value = super().popitem()
        self._invalidate()
        return value

    def setdefault(self, *args):
        value = super().setdefault(*args)
        self._invalidate()
        return value

    def update(self, *args, **kwargs):
        super().update(*args, **kwargs)
        self._invalidate()

    def __ior__(self, other):
        self.update(other)
        return self

    def token_counts(self, scope_files=None):
        if self._by_file is None:
            self._by_file = defaultdict(list)
            for node in self.values():
                self._by_file[node.relative_path].append(node)
        paths = self._by_file.keys() if scope_files is None else scope_files
        result = {}
        for path in paths:
            if path not in self._by_file:
                continue
            if path not in self._totals:
                self._totals[path] = sum(count_tokens(node.source_code or "") for node in self._by_file[path])
            result[path] = self._totals[path]
        return result


def file_token_counts(components: dict[str, Node], scope_files=None) -> dict[str, int]:""")
edit(scope, """    totals: dict[str, int] = defaultdict(int)
    for node in components.values():
        totals[node.relative_path] += count_tokens(node.source_code or "")""", """    if isinstance(components, IndexedComponents):
        return components.token_counts(scope_files)
    totals: dict[str, int] = defaultdict(int)
    for node in components.values():
        if scope_files is None or node.relative_path in scope_files:
            totals[node.relative_path] += count_tokens(node.source_code or "")""")
edit(scope, """def get_module_token_count(components: dict[str, Node], scope_files: set[str] | None = None) -> int:
    return sum(""", """def get_module_token_count(components: dict[str, Node], scope_files: set[str] | None = None) -> int:
    if isinstance(components, IndexedComponents):
        return sum(components.token_counts(scope_files).values())
    return sum(""")
edit(scope, """    sizes = file_token_counts(components)
    files = {name: component_files(info["components"], components) for name, info in result.items()}""", """    files = {name: component_files(info["components"], components) for name, info in result.items()}
    sizes = file_token_counts(components, set().union(*files.values()))""")
edit(scope, """    sizes = file_token_counts(components)
    loads = {name: sum(sizes[path] for path in paths) for name, paths in assigned.items()}""", """    sizes = file_token_counts(components, set(by_file))
    loads = {name: sum(sizes[path] for path in paths) for name, paths in assigned.items()}""")
# Prefix sets preserve the original proximity score while avoiding all-pairs comparisons.
edit(scope, """    for path in sorted(by_file.keys() - votes.keys()):
        winner = min(
            assigned,
            key=lambda name: (
                -max(proximity(path, other) for other in assigned[name]),
                loads[name],
                name,
            ),
        )
        assigned[winner].append(path)
        loads[winner] += sizes[path]""", """    def prefixes(path):
        parts = path.split("/")[:-1]
        return [tuple(parts[:i]) for i in range(1, len(parts) + 1)]

    group_prefixes = {name: {prefix for path in paths for prefix in prefixes(path)}
                      for name, paths in assigned.items()}
    for path in sorted(by_file.keys() - votes.keys()):
        candidates = prefixes(path)
        winner = min(
            assigned,
            key=lambda name: (
                -max((len(prefix) for prefix in candidates if prefix in group_prefixes[name]), default=0),
                loads[name],
                name,
            ),
        )
        assigned[winner].append(path)
        group_prefixes[winner].update(candidates)
        loads[winner] += sizes[path]""")
edit(builder, "return components, keep_leaf_nodes", """from codewiki.src.be.module_scope import IndexedComponents
        return IndexedComponents(components), keep_leaf_nodes""")
# 6. Avoid giant repeated strings, and classify batches using normalized Windows separators.
edit(cluster, '''    potential_core_components = ""
    potential_core_components_with_code = ""''', '''    potential_core_components = []
    potential_core_components_with_code = []''')
for old, new in [
    ('potential_core_components += f"{header}\\n"', 'potential_core_components.append(f"{header}\\n")'),
    ('potential_core_components_with_code += f"{header}\\n"', 'potential_core_components_with_code.append(f"{header}\\n")'),
    ('potential_core_components += f"\\t{leaf_node}\\n"', 'potential_core_components.append(f"\\t{leaf_node}\\n")'),
    ('potential_core_components_with_code += f"\\t{leaf_node}\\n"', 'potential_core_components_with_code.append(f"\\t{leaf_node}\\n")'),
    ('potential_core_components_with_code += f"{components[leaf_node].source_code}\\n"', 'potential_core_components_with_code.append(f"{components[leaf_node].source_code}\\n")'),
    ('return potential_core_components, potential_core_components_with_code', 'return "".join(potential_core_components), "".join(potential_core_components_with_code)'),
]:
    edit(cluster, old, new)
edit(cluster, 'return components[node].relative_path.strip("/").split("/")', 'return components[node].relative_path.replace("\\\\", "/").strip("/").split("/")')
edit(cluster, '        return [nodes[i : i + size] for i in range(0, len(nodes), size)]', '''        batches = []
        start = 0
        while start < len(nodes):
            count = min(size, len(nodes) - start)
            while count > 1 and not fits(nodes[start:start + count]):
                count = (count + 1) // 2
            batches.append(nodes[start:start + count])
            start += count
        return batches''')
# Cache versions change only for completed graph snapshots, not compatible per-file AST results.
# File-level keys are unchanged because import classification and relation matching are equivalent.


v4 = commit("v4")
for name, parent in (("codewiki-v4.patch", base), ("codewiki-v2-to-v4.patch", v2_head), ("codewiki-v3-to-v4.patch", v3_head)):
    patch = out / name
    patch.write_bytes(run("diff", "--binary", "--full-index", parent, v4))
    run("reset", "--hard", parent)
    run("apply", "--check", str(patch))
    run("apply", str(patch))
    run("add", ".")
    assert run("diff", "--cached", v4) == b"", name
    run("reset", "--hard", v4)
for path in (*files, helper_path, retry_path, checkpoint_path):
    shutil.copyfile(work / path, site / path)
    compile((site / path).read_bytes(), str(site / path), "exec")
sys.path.insert(0, str(site))

# Fault-injection tests using the actual deployed dependencies.
import asyncio, httpx, types
from codewiki.src.be.resilient_http import RetryClient, AsyncRetryClient, sync_client, async_provider
from codewiki.src.be.dependency_analyzer.checkpoint import PythonCheckpoint, manifest, save_graph, load_graph
from codewiki.src.be.dependency_analyzer.ast_parser import DependencyParser
from codewiki.src.be.dependency_analyzer.models.core import Node
os.environ["CODEWIKI_API_RETRY_DELAY"] = "0.1"
os.environ["CODEWIKI_API_RETRY_MAX_DELAY"] = "0.1"
attempts = []
def mock(request):
    attempts.append(1)
    if len(attempts) == 1:
        raise httpx.ReadTimeout("injected timeout", request=request)
    return httpx.Response(503 if len(attempts) == 2 else 200, json={"ok": True})
with RetryClient(transport=httpx.MockTransport(mock)) as c:
    assert c.post("https://example.invalid/v1/chat/completions", json={"model":"test"}).status_code == 200
assert len(attempts) == 3
attempts.clear()
def denied(request):
    attempts.append(1)
    return httpx.Response(401)
with RetryClient(transport=httpx.MockTransport(denied)) as c:
    assert c.post("https://example.invalid", json={}).status_code == 401
assert len(attempts) == 1
async def test_async():
    count = 0
    async def mock_async(request):
        nonlocal count
        count += 1
        if count == 1:
            raise httpx.ConnectError("injected", request=request)
        return httpx.Response(429 if count == 2 else 200, json={"ok": True})
    async with AsyncRetryClient(transport=httpx.MockTransport(mock_async)) as c:
        assert (await c.post("https://example.invalid", json={})).status_code == 200
    assert count == 3
asyncio.run(test_async())
conf = types.SimpleNamespace(llm_base_url="https://example.invalid/v1", llm_api_key="test")
client = sync_client(conf)
client.close()
provider = async_provider(conf)
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    source = td / "source"
    source.mkdir()
    p = source / "sample.py"
    p.write_text("def f():\n    print 1\n    return g()\ndef g():\n    return 1\n", encoding="utf-8")
    folder = td / "resume"
    # A completed analysis is reusable after a fresh process/parser instance.
    a = DependencyParser(str(source), use_gitignore=False)
    a.checkpoint_dir = folder
    first = a.parse_repository()
    assert first and any(x.name == "f" for x in first.values()), first
    assert (folder / "graph.jsonl.gz").is_file()
    b = DependencyParser(str(source), use_gitignore=False)
    b.checkpoint_dir = folder
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected repeated analysis")
    b.analysis_service._analyze_call_graph = forbidden
    second = b.parse_repository()
    assert set(second) == set(first)
    # Remove graph snapshot: per-file SQLite checkpoint still survives.
    (folder / "graph.jsonl.gz").unlink()
    c = DependencyParser(str(source), use_gitignore=False)
    c.checkpoint_dir = folder
    third = c.parse_repository()
    assert set(third) == set(first)
    report = json.loads((folder / "python27-report.json").read_text(encoding="utf-8"))
    assert report["cached"] >= 1, report
    p.write_text("def changed():\n    return 3\n", encoding="utf-8")
    d = DependencyParser(str(source), use_gitignore=False)
    d.checkpoint_dir = folder
    assert any(x.name == "changed" for x in d.parse_repository().values())
print("V3 patch apply, HTTP fault injection, completed graph reuse, per-file restart and invalidation passed")

(out / "update_monitor_v3.py").write_text("\"\"\"Run with the portable Python: update_monitor_v3.py PATH_TO_MONITOR.py\"\"\"\nimport pathlib, re, shutil, sys\np = pathlib.Path(sys.argv[1]).resolve()\nraw = p.read_bytes()\nsource = raw.decode(\"utf-8-sig\")\nif 'CODEWIKI_RESUME_NONINTERACTIVE' in source:\n    print(\"Already updated\")\n    sys.exit(0)\nsource, n = re.subn(r\"(?m)^IDLE_RESTART\\s*=.*$\", \"IDLE_RESTART = 0  # V3: never kill a live request for silence\", source)\nif n != 1 or \"ENV = os.environ.copy()\" not in source:\n    raise SystemExit(\"Unknown monitor version; no changes made\")\nsource = source.replace(\"ENV = os.environ.copy()\", 'ENV = os.environ.copy()\\nENV[\"CODEWIKI_RESUME_NONINTERACTIVE\"] = \"1\"')\ncompile(source, str(p), \"exec\")\nbackup = p.with_name(p.name + \".v2.bak\")\nif backup.exists():\n    raise SystemExit(\"Backup already exists; no changes made\")\nshutil.copyfile(p, backup)\ntemp = p.with_name(p.name + \".v3.tmp\")\ntemp.write_text(source, encoding=\"utf-8\", newline=\"\\n\")\ntemp.replace(p)\nprint(\"Monitor upgraded; backup:\", backup)\n", encoding="utf-8")


import time, random
from codewiki.src.be.dependency_analyzer.ast_parser import DependencyParser
from codewiki.src.be.dependency_analyzer.analyzers.python import ProjectModuleIndex, is_project_import
from codewiki.src.be.dependency_analyzer.analysis.call_graph_analyzer import CallGraphAnalyzer
from codewiki.src.be.dependency_analyzer.models.core import Node
from codewiki.src.be.dependency_analyzer.topo_sort import detect_cycles, topological_sort, dependency_first_dfs
from codewiki.src.be.module_scope import IndexedComponents, file_token_counts, get_module_token_count, normalize_module_partition
from codewiki.src.be.cluster_modules import partition_leaf_nodes_by_structure, format_potential_core_components
rng = random.Random(42)
modules = {"src.foo.bar", "a.b.c", "a..z", "x", "root.pkg.x"}
indexed = ProjectModuleIndex(modules)
for target in ["foo", "foo.bar", "src.foo", "a.b.c", "b.c", "a..z", "", "x", "z", "missing", "fo", "pkg.x"]:
    assert is_project_import(target, indexed) == is_project_import(target, modules), target
def node(i, name=None, path=None):
    return Node(id=str(i), name=name or str(i), component_type="function", file_path=path or "p.py",
                relative_path=path or "p.py", language="python", source_code="def f(): pass")
with tempfile.TemporaryDirectory() as td:
    p = DependencyParser(td, use_gitignore=False)
    # Duplicate names keep first component as original fallback; missing calls remain unbound.
    p._build_components_from_analysis({"functions":[node(0,"dup").model_dump(),node(1,"dup").model_dump(),node(2,"caller").model_dump()],
                                      "relationships":[{"caller":"2","callee":"dup"},{"caller":"2","callee":"missing"}]})
    assert p.components["2"].depends_on == {"0"}
    dest = pathlib.Path(td) / "graph.json"
    assert p.save_dependency_graph(str(dest), return_result=False) is None
    assert json.loads(dest.read_text(encoding="utf-8"))["2"]["depends_on"] == ["0"]
    # Large worst-case missing callee workload.
    size = 30000
    nodes = [node(i,"shared" if i % 2 else str(i)).model_dump() for i in range(size)]
    edges = [{"caller":str(i%size),"callee":"unknown"+str(i)} for i in range(60000)]
    p = DependencyParser(td, use_gitignore=False)
    start = time.perf_counter()
    p._build_components_from_analysis({"functions":nodes,"relationships":edges})
    mapping_seconds = time.perf_counter()-start
    assert len(p.components)==size and not any(n.depends_on for n in p.components.values())
    assert mapping_seconds < 45, mapping_seconds
    analyzer_obj = CallGraphAnalyzer()
    analyzer_obj.functions = p.components
    start=time.perf_counter()
    indexes = analyzer_obj._build_resolution_indexes()
    index_seconds=time.perf_counter()-start
    assert len(indexes["exact"]["shared"]) == size//2
    assert len(indexes["exact"]["0"]) == 1
    assert index_seconds < 30, index_seconds
    del analyzer_obj, indexes, nodes, edges, p
    print("PERF: 30k nodes + 60k misses mapping",mapping_seconds,"seconds; duplicate index",index_seconds,"seconds")
chain={str(i):{str(i+1)} if i<19999 else set() for i in range(20000)}
assert detect_cycles(chain)==[]
assert topological_sort(chain)==[str(i) for i in range(19999,-1,-1)]
assert dependency_first_dfs(chain)==[str(i) for i in range(19999,-1,-1)]
chain["19999"]={"0"}
assert len(detect_cycles(chain)[0])==20000
raw={"0":node(0,path="a/one.py"),"1":node(1,path="a/two.py"),"2":node(2,path="b/three.py"),"3":node(3,path="a/sub/four.py")}
idx=IndexedComponents(raw)
assert file_token_counts(idx)==file_token_counts(raw)
assert get_module_token_count(idx,{"a/one.py"})==get_module_token_count(raw,{"a/one.py"})
from codewiki.src.be import module_scope
original_count = module_scope.count_tokens
def forbidden(*args): raise AssertionError("repeated tokenization")
module_scope.count_tokens=forbidden
assert file_token_counts(idx)==idx.token_counts()
module_scope.count_tokens=original_count
idx["4"]=node(4,path="b/five.py")
assert file_token_counts(idx)==file_token_counts(dict(idx))
proposal={"left":{"components":["0"]},"right":{"components":["2"]}}
partition=normalize_module_partition(proposal,list(raw),idx)
assert set(partition["left"]["components"])=={"0","1","3"}
assert partition["right"]["components"]==["2"]
long_nodes={str(i):node(i,path="same.py") for i in range(30)}
fits=lambda ids: sum(int(x)+1 for x in ids)<=60
batches=partition_leaf_nodes_by_structure(list(long_nodes),long_nodes,fits)
assert sorted(x for b in batches for x in b)==sorted(long_nodes)
assert all(fits(b) for b in batches)
a,b=format_potential_core_components(["0"],raw)
assert a=="# a/one.py\n\t0\n" and b==a+"def f(): pass\n"
(out / "performance-report.json").write_text(json.dumps({"synthetic_components":size,"synthetic_unmatched_edges":60000,"component_mapping_seconds":mapping_seconds,"resolution_index_seconds":index_seconds,"deep_graph_nodes":20000},indent=2),encoding="utf-8")
print("V4 performance and correctness tests passed")
