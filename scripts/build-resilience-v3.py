RETRY = "\"\"\"Retry transient OpenAI-compatible HTTP failures without restarting the agent.\"\"\"\nimport asyncio\nimport logging\nimport os\nimport time\nfrom datetime import datetime, timezone\nfrom email.utils import parsedate_to_datetime\nimport httpx\n\nlog = logging.getLogger(__name__)\nRETRY_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}\n\ndef _number(name, default, minimum=0):\n    try:\n        return max(minimum, float(os.environ.get(name, default)))\n    except (ValueError, TypeError):\n        return default\n\ndef timeout():\n    return httpx.Timeout(_number(\"CODEWIKI_API_TIMEOUT\", 600, 1),\n                         connect=_number(\"CODEWIKI_API_CONNECT_TIMEOUT\", 30, 1))\n\ndef _delay(attempt, response=None):\n    start = _number(\"CODEWIKI_API_RETRY_DELAY\", 30, 0.1)\n    cap = max(start, _number(\"CODEWIKI_API_RETRY_MAX_DELAY\", 120, 0.1))\n    wait = min(cap, start * (2 ** min(attempt - 1, 16)))\n    if response is not None:\n        value = response.headers.get(\"Retry-After\")\n        if value:\n            try:\n                seconds = float(value)\n            except ValueError:\n                try:\n                    seconds = (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()\n                except (ValueError, TypeError, OverflowError):\n                    seconds = 0\n            wait = max(wait, min(3600, seconds))\n    return wait\n\ndef _can_retry(attempt):\n    limit = int(_number(\"CODEWIKI_API_MAX_RETRIES\", 0))\n    return not limit or attempt <= limit\n\ndef _transient(exc):\n    return isinstance(exc, (httpx.TimeoutException, httpx.NetworkError,\n                            httpx.RemoteProtocolError, httpx.ProxyError,\n                            httpx.ReadError, httpx.WriteError))\n\ndef _replayable(request):\n    # OpenAI JSON bodies are buffered. Never replay arbitrary streamed uploads.\n    try:\n        request.content\n        return request.method in (\"GET\", \"POST\")\n    except httpx.RequestNotRead:\n        return False\n\nclass RetryClient(httpx.Client):\n    def send(self, request, *args, **kwargs):\n        attempt = 0\n        while True:\n            attempt += 1\n            response = None\n            try:\n                response = super().send(request, *args, **kwargs)\n            except httpx.TransportError as exc:\n                if not (_transient(exc) and _replayable(request) and _can_retry(attempt)):\n                    raise\n                reason = type(exc).__name__\n            else:\n                if response.status_code not in RETRY_STATUS or not _replayable(request) or not _can_retry(attempt):\n                    return response\n                reason = f\"HTTP {response.status_code}\"\n            delay = _delay(attempt, response)\n            if response is not None:\n                response.close()\n            log.warning(\"LLM request retry #%d (%s); waiting %.1fs without restarting\", attempt, reason, delay)\n            time.sleep(delay)\n\nclass AsyncRetryClient(httpx.AsyncClient):\n    async def send(self, request, *args, **kwargs):\n        attempt = 0\n        while True:\n            attempt += 1\n            response = None\n            try:\n                response = await super().send(request, *args, **kwargs)\n            except httpx.TransportError as exc:\n                if not (_transient(exc) and _replayable(request) and _can_retry(attempt)):\n                    raise\n                reason = type(exc).__name__\n            else:\n                if response.status_code not in RETRY_STATUS or not _replayable(request) or not _can_retry(attempt):\n                    return response\n                reason = f\"HTTP {response.status_code}\"\n            delay = _delay(attempt, response)\n            if response is not None:\n                await response.aclose()\n            log.warning(\"LLM request retry #%d (%s); waiting %.1fs without restarting\", attempt, reason, delay)\n            await asyncio.sleep(delay)\n\ndef sync_client(config):\n    from openai import OpenAI\n    return OpenAI(base_url=config.llm_base_url, api_key=config.llm_api_key,\n                  timeout=timeout(), max_retries=0, http_client=RetryClient(timeout=timeout()))\n\ndef async_provider(config):\n    from openai import AsyncOpenAI\n    from pydantic_ai.providers.openai import OpenAIProvider\n    client = AsyncOpenAI(base_url=config.llm_base_url, api_key=config.llm_api_key,\n                        timeout=timeout(), max_retries=0, http_client=AsyncRetryClient(timeout=timeout()))\n    return OpenAIProvider(openai_client=client)\n"
CHECKPOINT = "\"\"\"Durable, content-addressed checkpoints for repository analysis.\"\"\"\nimport gzip\nimport hashlib\nimport json\nimport logging\nimport os\nimport sqlite3\nimport tempfile\nfrom pathlib import Path\nfrom codewiki.src.be.dependency_analyzer.models.core import Node, CallRelationship\nfrom codewiki.src.be.dependency_analyzer.utils.security import assert_safe_path\n\nlog = logging.getLogger(__name__)\nVERSION = \"codewiki-v3-20261202-1\"\n\ndef digest(value):\n    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,\n                                     separators=(\",\", \":\")).encode()).hexdigest()\n\ndef manifest(base, tree, settings):\n    base = Path(base).resolve()\n    h = hashlib.sha256()\n    h.update(digest([VERSION, str(base), settings]).encode())\n    def visit(entry):\n        if entry.get(\"type\") == \"file\":\n            path = base / entry[\"path\"]\n            assert_safe_path(base, path)\n            h.update(digest(entry[\"path\"]).encode())\n            file_hash = hashlib.sha256()\n            before = path.stat()\n            with path.open(\"rb\") as f:\n                for block in iter(lambda: f.read(1024*1024), b\"\"):\n                    file_hash.update(block)\n            after = path.stat()\n            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):\n                raise OSError(\"Source changed during fingerprint: \" + str(path))\n            h.update(file_hash.digest())\n        else:\n            for child in sorted(entry.get(\"children\", []), key=lambda e: e[\"path\"]):\n                visit(child)\n    visit(tree or {})\n    return h.hexdigest()\n\nclass PythonCheckpoint:\n    def __init__(self, directory):\n        self.directory = Path(directory)\n        self.directory.mkdir(parents=True, exist_ok=True)\n        self.report_path = self.directory / \"python27-report.json\"\n        self.db = sqlite3.connect(self.directory / \"python-files.sqlite3\", timeout=30)\n        self.db.execute(\"PRAGMA journal_mode=WAL\")\n        self.db.execute(\"PRAGMA synchronous=FULL\")\n        self.db.execute(\"CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, payload TEXT NOT NULL)\")\n        self.db.commit()\n        self.hits = self.misses = self.failures = 0\n\n    def close(self):\n        self.db.close()\n\n    def lookup(self, path, fingerprint):\n        row = self.db.execute(\"SELECT payload FROM files WHERE path=? AND fingerprint=?\", (path, fingerprint)).fetchone()\n        if row is None:\n            self.misses += 1\n            return None\n        try:\n            data = json.loads(row[0])\n            result = ([Node.model_validate(x) for x in data[\"nodes\"]],\n                      [CallRelationship.model_validate(x) for x in data[\"edges\"]],\n                      set(data[\"roots\"]))\n        except (ValueError, TypeError, KeyError):\n            self.misses += 1\n            return None\n        self.hits += 1\n        return result\n\n    def save(self, path, fingerprint, functions, relationships, roots):\n        payload = json.dumps({\"nodes\": [n.model_dump(mode=\"json\") for n in functions],\n                              \"edges\": [e.model_dump(mode=\"json\") for e in relationships],\n                              \"roots\": sorted(roots)}, ensure_ascii=True)\n        with self.db:\n            self.db.execute(\"INSERT OR REPLACE INTO files VALUES (?,?,?)\", (path, fingerprint, payload))\n\ndef load_graph(directory, fingerprint):\n    path = Path(directory) / \"graph.jsonl.gz\"\n    if not path.is_file():\n        return None\n    try:\n        with gzip.open(path, \"rt\", encoding=\"utf-8\") as f:\n            head = json.loads(f.readline())\n            if head.get(\"fingerprint\") != fingerprint:\n                return None\n            nodes = {}\n            for line in f:\n                row = json.loads(line)\n                if row.get(\"end\"):\n                    if len(nodes) != head[\"count\"] or f.read(1):\n                        raise ValueError(\"Incomplete graph checkpoint\")\n                    log.info(\"Restored completed dependency graph: %d components\", len(nodes))\n                    return nodes, head.get(\"artifact_index\")\n                node = Node.model_validate(row)\n                nodes[node.id] = node\n            raise ValueError(\"Graph checkpoint missing end marker\")\n    except (OSError, EOFError, ValueError, TypeError, KeyError):\n        log.warning(\"Dependency checkpoint invalid; rebuilding\", exc_info=True)\n        return None\n\ndef save_graph(directory, fingerprint, components, artifact_index):\n    directory = Path(directory)\n    directory.mkdir(parents=True, exist_ok=True)\n    fd, name = tempfile.mkstemp(dir=directory, suffix=\".tmp\")\n    os.close(fd)\n    try:\n        with gzip.open(name, \"wt\", encoding=\"utf-8\", compresslevel=3) as f:\n            f.write(json.dumps({\"fingerprint\": fingerprint, \"count\": len(components),\n                                \"artifact_index\": artifact_index}, ensure_ascii=True) + \"\\n\")\n            for key in sorted(components):\n                f.write(components[key].model_dump_json() + \"\\n\")\n            f.write('{\"end\":true}\\n')\n        with open(name, \"rb+\") as f:\n            os.fsync(f.fileno())\n        os.replace(name, directory / \"graph.jsonl.gz\")\n        log.info(\"Saved completed dependency graph checkpoint: %d components\", len(components))\n    finally:\n        if os.path.exists(name):\n            os.unlink(name)\n"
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
files = (llm, analyzer, security, graph, parser, builder, generate)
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
def edit(path, old, new, count=1):
    p = work / path
    raw = p.read_bytes()
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    old, new = [s.encode().replace(b"\n", eol) for s in (old,new)]
    if raw.count(old) != count:
        raise RuntimeError(f"Expected {count} anchors in {path}, found {raw.count(old)}: {old!r}")
    p.write_bytes(raw.replace(old,new))
(work / retry_path).write_text(RETRY, encoding="utf-8", newline="\n")
(work / checkpoint_path).write_text(CHECKPOINT, encoding="utf-8", newline="\n")
edit(llm, "provider=OpenAIProvider(base_url=config.llm_base_url, api_key=config.llm_api_key),", "provider=_resilient_provider(config),", 2)
edit(llm, "def create_main_model(config: Config) -> Model:", """def _resilient_provider(config):
    if getattr(config, "provider", "openai-compatible") == "openai-compatible":
        from codewiki.src.be.resilient_http import async_provider
        return async_provider(config)
    return OpenAIProvider(base_url=config.llm_base_url, api_key=config.llm_api_key)


def create_main_model(config: Config) -> Model:""")
edit(llm, "return OpenAI(base_url=config.llm_base_url, api_key=config.llm_api_key)", """if getattr(config, "provider", "openai-compatible") == "openai-compatible":
        from codewiki.src.be.resilient_http import sync_client
        return sync_client(config)
    return OpenAI(base_url=config.llm_base_url, api_key=config.llm_api_key)""")
# Do not cache failed or partially visited Python files.
edit(analyzer, "def analyze(self):", "def analyze(self, strict=False):")
edit(analyzer, 'logger.warning(f"Could not parse {self.file_path}: {e}")', 'logger.warning(f"Could not parse {self.file_path}: {e}")\n            if strict:\n                raise')
edit(analyzer, 'logger.error(f"Error analyzing {self.file_path}: {e}", exc_info=True)', 'logger.error(f"Error analyzing {self.file_path}: {e}", exc_info=True)\n            if strict:\n                raise')
edit(analyzer, "project_modules: Optional[Set[str]] = None,\n) -> Tuple", "project_modules: Optional[Set[str]] = None,\n    strict: bool = False,\n) -> Tuple")
edit(analyzer, "analyzer.analyze()", "analyzer.analyze(strict=strict)")
edit(helper_path, '_counts = {"native": 0, "converted": 0, "failed": 0}', '_counts = {"native": 0, "converted": 0, "cached": 0, "failed": 0}')
edit(helper_path, 'def write_report():', 'def write_report(path=None):')
edit(helper_path, '("native", "converted", "failed")', '("native", "converted", "cached", "failed")')
edit(helper_path, 'path = Path(os.environ.get("CODEWIKI_PY27_REPORT", "codewiki-python27-report.json")).resolve()', 'path = Path(os.environ.get("CODEWIKI_PY27_REPORT") or path or "codewiki-python27-report.json").resolve()')
edit(helper_path, '"Python parsing: %d total, %d native, %d converted, %d failed",\n                total, report["native"], report["converted"], report["failed"]', '"Python parsing: %d total, %d native, %d converted, %d cached, %d failed",\n                total, report["native"], report["converted"], report["cached"], report["failed"]')
edit(graph, 'self._python_project_modules: set = set()', 'self.python_checkpoint = None\n        self._python_project_modules: set = set()')
edit(graph, 'self._python_project_modules = self._collect_python_modules(code_files)', '''self._python_project_modules = self._collect_python_modules(code_files)
        from codewiki.src.be.dependency_analyzer.checkpoint import digest
        self._python_context = digest([str(Path(base_dir).resolve()), sorted(self._python_project_modules)])''')
edit(graph, 'write_report()', '''write_report(self.python_checkpoint.report_path if self.python_checkpoint else None)
        if self.python_checkpoint:
            logger.info("Python checkpoint: %d reused, %d newly analyzed, %d failed",
                        self.python_checkpoint.hits, self.python_checkpoint.misses,
                        self.python_checkpoint.failures)''')
edit(graph, '''            functions, relationships, external_import_roots = analyze_python_file(
                file_path,
                content,
                repo_path=base_dir,
                project_modules=self._python_project_modules,
            )''', '''            cp = self.python_checkpoint
            cached = None
            if cp:
                from codewiki.src.be.dependency_analyzer.checkpoint import VERSION, digest
                from codewiki.src.be.dependency_analyzer.analyzers.python27_compat import _record
                key = str(Path(file_path).relative_to(Path(base_dir)))
                fingerprint = digest([VERSION, self._python_context, key, content])
                cached = cp.lookup(key, fingerprint)
            if cached is not None:
                functions, relationships, external_import_roots = cached
                _record("cached", file_path)
            else:
                functions, relationships, external_import_roots = analyze_python_file(
                    file_path, content, repo_path=base_dir,
                    project_modules=self._python_project_modules, strict=True,
                )
                if cp:
                    cp.save(key, fingerprint, functions, relationships, external_import_roots)''')
edit(graph, 'logger.exception(f"Failed to analyze Python file {file_path}")', '''if self.python_checkpoint:
                self.python_checkpoint.failures += 1
            logger.exception(f"Failed to analyze Python file {file_path}")''')
# Parser checkpoints only for CLI builder; use selected tree + actual content hash.
edit(parser, 'self.analysis_service = AnalysisService()', 'self.analysis_service = AnalysisService()\n        self.checkpoint_dir = None')
edit(parser, '''        call_graph_result = self.analysis_service._analyze_call_graph(
            structure_result["file_tree"], self.repo_path, artifact_options=self.artifact_options
        )''', '''        cp = None
        fingerprint = None
        if self.checkpoint_dir:
            from codewiki.src.be.dependency_analyzer.checkpoint import (
                PythonCheckpoint, manifest, load_graph, save_graph,
            )
            settings = [self.include_patterns, self.exclude_patterns, self.use_gitignore,
                        repr(self.artifact_options)]
            try:
                fingerprint = manifest(self.repo_path, structure_result["file_tree"], settings)
                cached = load_graph(self.checkpoint_dir, fingerprint)
                if cached is not None:
                    self.components, self.artifact_index = cached
                    return self.components
            except OSError:
                logger.warning("Cannot fingerprint all selected files; using per-file resume only",
                               exc_info=True)
            cp = PythonCheckpoint(self.checkpoint_dir)
            self.analysis_service.call_graph_analyzer.python_checkpoint = cp
        try:
            call_graph_result = self.analysis_service._analyze_call_graph(
                structure_result["file_tree"], self.repo_path, artifact_options=self.artifact_options
            )
        finally:
            self.analysis_service.call_graph_analyzer.python_checkpoint = None
            if cp:
                cp.close()''')
edit(parser, 'self._retain_symbol_free_files(call_graph_result.get("source_files", []))', '''self._retain_symbol_free_files(call_graph_result.get("source_files", []))
        if cp and fingerprint and not cp.failures:
            # Recheck the snapshot so concurrent source edits cannot be committed as valid.
            try:
                if fingerprint == manifest(self.repo_path, structure_result["file_tree"], settings):
                    save_graph(self.checkpoint_dir, fingerprint, self.components, self.artifact_index)
                else:
                    logger.warning("Source changed during analysis; graph checkpoint not saved")
            except OSError:
                logger.warning("Could not save completed graph checkpoint", exc_info=True)''')
# Atomic graph export, preserving upstream JSON layout.
edit(parser, '''        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)''', '''        import tempfile
        fd, temp = tempfile.mkstemp(dir=dir_name or ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, output_path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)''')
edit(builder, "filtered_folders = None", '''if os.environ.get("CODEWIKI_DISABLE_CHECKPOINT") != "1":
            parser.checkpoint_dir = os.path.join(self.config.output_dir, ".codewiki-resume")
        filtered_folders = None''')
# Monitor may opt into noninteractive reuse, without changing interactive CLI behavior.
edit(generate, 'and not click.confirm(', 'and __import__("os").environ.get("CODEWIKI_RESUME_NONINTERACTIVE") != "1"\n            and not click.confirm(')
edit(generate, 'output_dir = Path(output).expanduser().resolve()', '''output_dir = Path(output).expanduser().resolve()
        if no_cache:
            __import__("os").environ["CODEWIKI_DISABLE_CHECKPOINT"] = "1"''')
v3 = commit("v3")
for name, parent in (("codewiki-v3.patch", base), ("codewiki-v2-to-v3.patch", v2_head)):
    patch = out / name
    patch.write_bytes(run("diff", "--binary", "--full-index", parent, v3))
    run("reset", "--hard", parent)
    run("apply", "--check", str(patch))
    run("apply", str(patch))
    run("add", ".")
    assert run("diff", "--cached", v3) == b"", name
    run("reset", "--hard", v3)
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
