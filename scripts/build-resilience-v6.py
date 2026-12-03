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



v4_patch = pathlib.Path.cwd() / "v4" / "codewiki-v3-to-v4.patch"
run("apply", "--check", str(v4_patch))
run("apply", str(v4_patch))
v4_head = commit("v4")


v5_patch = pathlib.Path.cwd() / "v5" / "codewiki-v4-to-v5.patch"
run("apply", "--check", str(v5_patch))
run("apply", str(v5_patch))
v5_head = commit("v5")

# Keep security path validation and use strict decoding before an explicitly logged fallback.
p = work / security
raw = p.read_bytes()
eol = b"\r\n" if b"\r\n" in raw else b"\n"
start = raw.index(b"def safe_open_text(")
end = raw.index(b"def safe_read_head(", start)
replacement = '''def safe_open_text(base_dir: Path, target: Path, encoding="utf-8"):
    assert_safe_path(base_dir, target)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(target), flags)
    with os.fdopen(fd, "rb") as f:
        data = f.read()

    def normalize(text):
        return text.replace("\\r\\n", "\\n").replace("\\r", "\\n")

    import logging
    log = logging.getLogger(__name__)
    if target.suffix.lower() not in (".py", ".pyw", ".pyx"):
        return normalize(data.decode(encoding, errors="replace"))

    import io
    import tokenize
    import codecs
    declared = None
    reason = None
    try:
        declared, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        return normalize(data.decode(declared))
    except (SyntaxError, UnicodeError, LookupError) as exc:
        reason = str(exc)

    # Bad/missing encoding cookie must never prevent trying another codec.
    attempted = set()
    if declared:
        try:
            attempted.add(codecs.lookup(declared).name)
        except LookupError:
            pass
    for candidate in ("utf-8-sig", "gb18030", encoding):
        try:
            canonical = codecs.lookup(candidate).name
            if canonical in attempted:
                continue
            attempted.add(canonical)
            text = data.decode(candidate)
        except (UnicodeError, LookupError):
            continue
        log.warning("Source encoding fallback: %s; declared=%s; decoded=%s; reason=%s",
                    target, declared or "unknown", candidate, reason)
        return normalize(text)

    log.warning("Source encoding loss: %s; declared=%s; reason=%s; using replacement characters",
                target, declared or "unknown", reason)
    return normalize(data.decode("utf-8", errors="replace"))


'''
p.write_bytes(raw[:start] + replacement.encode().replace(b"\n",eol) + raw[end:])

# Distinguish deterministic syntax failures from transient read/analysis failures.
edit(checkpoint_path, "self.hits = self.misses = self.failures = 0", "self.hits = self.misses = self.failures = 0\n        self.syntax_failures = []")
edit(graph, """        except SyntaxError as exc:
            if self.python_checkpoint:
                self.python_checkpoint.failures += 1
            logger.debug("Python file not cached after syntax failure: %s: %s", file_path, exc)""", """        except SyntaxError as exc:
            if self.python_checkpoint:
                self.python_checkpoint.failures += 1
                self.python_checkpoint.syntax_failures.append({"file": str(file_path), "error": str(exc)})
            logger.debug("Python file not cached after syntax failure: %s: %s", file_path, exc)""")
# Account for errors swallowed by the general per-file wrapper.
edit(graph, '        except TimeoutError as e:\n            logger.warning(', '        except TimeoutError as e:\n            if self.python_checkpoint:\n                self.python_checkpoint.failures += 1\n            logger.warning(')
edit(graph, '        except Exception as e:  # noqa: BLE001 — per-file analysis is best-effort\n            logger.debug(', '        except Exception as e:  # noqa: BLE001 — per-file analysis is best-effort\n            if self.python_checkpoint:\n                self.python_checkpoint.failures += 1\n            logger.debug(')
# Preserve the V3-V5 per-file cache fingerprint. Invalidate only completed graph snapshots.
edit(parser, 'repr(self.artifact_options)]', 'repr(self.artifact_options), "graph-v6-decoder-1"]')
edit(parser, 'self.checkpoint_dir = None', 'self.checkpoint_dir = None\n        self.retention_failures = []')
edit(parser, '''            except OSError as exc:
                logger.warning("Cannot retain source file %s: %s", relative, exc)
                continue''', '''            except (OSError, UnicodeError, LookupError, SyntaxError) as exc:
                self.retention_failures.append({"file": relative, "error": str(exc)})
                logger.warning("Cannot retain source file %s: %s", relative, exc)
                continue''')
edit(parser, "if cp and fingerprint and not cp.failures:", """if cp and fingerprint and not self.retention_failures and cp.failures == len(cp.syntax_failures):
            # A syntax-invalid file can still have a retained source node. Do not
            # discard the whole graph just because a few files have no AST.""")
edit(parser, "save_graph(self.checkpoint_dir, fingerprint, self.components, self.artifact_index)", """save_graph(self.checkpoint_dir, fingerprint, self.components, self.artifact_index,
                               syntax_failures=cp.syntax_failures)""")
# Never cache a snapshot with transient I/O failures; distinguish it in the log.
edit(parser, '''            except OSError:
                logger.warning("Could not save completed graph checkpoint", exc_info=True)''', '''            except OSError:
                logger.warning("Could not save completed graph checkpoint", exc_info=True)
        elif cp:
            logger.warning("Graph snapshot not saved: %d non-syntax analysis failures, %d source retention failures; per-file checkpoints retained",
                           cp.failures - len(cp.syntax_failures), len(self.retention_failures))''')
# Mark a best-effort graph with syntax diagnostics in its header.
edit(checkpoint_path, '''            nodes = {}
            for line in f:''', '''            syntax_failures = head.get("syntax_failures", [])
            if syntax_failures and os.environ.get("CODEWIKI_RETRY_INCOMPLETE_GRAPH") == "1":
                log.info("Retrying %d previously failed Python files; keeping successful file checkpoints", len(syntax_failures))
                return None
            nodes = {}
            for line in f:''')
edit(checkpoint_path, '''                    log.info("Restored completed dependency graph: %d components", len(nodes))''', '''                    if syntax_failures:
                        log.warning("Restored best-effort dependency graph: %d components, %d Python syntax failures; set CODEWIKI_RETRY_INCOMPLETE_GRAPH=1 to retry",
                                    len(nodes), len(syntax_failures))
                    else:
                        log.info("Restored completed dependency graph: %d components", len(nodes))''')
edit(checkpoint_path, "def save_graph(directory, fingerprint, components, artifact_index):",
     "def save_graph(directory, fingerprint, components, artifact_index, *, syntax_failures=None):")
edit(checkpoint_path, '''"artifact_index": artifact_index}, ensure_ascii=True) + "\\n")''', '''"artifact_index": artifact_index, "syntax_failures": syntax_failures or []}, ensure_ascii=True) + "\\n")''')
edit(checkpoint_path, '''        log.info("Saved completed dependency graph checkpoint: %d components", len(components))''', '''        if syntax_failures:
            log.warning("Saved best-effort dependency graph checkpoint: %d components, %d Python syntax failures",
                        len(components), len(syntax_failures))
        else:
            log.info("Saved completed dependency graph checkpoint: %d components", len(components))''')
# Show cache hits during the long sweep, rather than only at the end.
edit(graph, '''                self._analyze_code_file(base_dir, file_info)
                files_analyzed += 1''', '''                self._analyze_code_file(base_dir, file_info)
                files_analyzed += 1
                if self.python_checkpoint and idx % 1000 == 0:
                    logger.info("Python resume: %d cached, %d misses, %d failed (%d/%d source files visited)",
                                self.python_checkpoint.hits, self.python_checkpoint.misses,
                                self.python_checkpoint.failures, idx, len(code_files))''')
v6 = commit("v6")
for name, parent in (("codewiki-v6.patch", base), ("codewiki-v2-to-v6.patch", v2_head),
                     ("codewiki-v3-to-v6.patch", v3_head), ("codewiki-v4-to-v6.patch", v4_head),
                     ("codewiki-v5-to-v6.patch", v5_head)):
    patch = out / name
    patch.write_bytes(run("diff", "--binary", "--full-index", parent, v6))
    run("reset", "--hard", parent)
    run("apply", "--check", str(patch))
    run("apply", str(patch))
    run("add", ".")
    assert run("diff", "--cached", v6) == b"", name
    run("reset", "--hard", v6)
for path in (*files, helper_path, retry_path, checkpoint_path):
    shutil.copyfile(work / path, site / path)
    compile((site / path).read_bytes(), str(site / path), "exec")
sys.path.insert(0, str(site))

import gzip, logging
from codewiki.src.be.dependency_analyzer.utils.security import safe_open_text
from codewiki.src.be.dependency_analyzer.ast_parser import DependencyParser
from codewiki.src.be.dependency_analyzer.analyzers.python27_compat import parse_compatible
from codewiki.src.be.dependency_analyzer.checkpoint import load_graph
logging.basicConfig(level=logging.INFO)
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    source = td / "source"
    source.mkdir()
    # Reproduce the user's exact failure type in a file with no AST symbols.
    text = "# coding: utf-8\n# \u6211\u4eec\u6d4b\u8bd5\nVALUE = 1\n"
    raw = text.encode("gbk")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        raise AssertionError("fixture must be invalid UTF8")
    wrong = source / "wrong_cookie.py"
    wrong.write_bytes(raw)
    assert safe_open_text(source, wrong) == text
    gbk = source / "correct_gbk.py"
    gbk_text = text.replace("utf-8", "gbk")
    gbk.write_bytes(gbk_text.encode("gbk"))
    assert safe_open_text(source, gbk) == gbk_text
    unknown = source / "unknown.py"
    unknown_text = "# coding: not-a-real-encoding\n# \u4e2d\u6587\nVALUE = 2\n"
    unknown.write_bytes(unknown_text.encode("utf-8"))
    assert safe_open_text(source, unknown) == unknown_text
    no_cookie = source / "no_cookie.py"
    no_cookie.write_bytes("# \u4e2d\u6587\nX=3\n".encode("gbk"))
    assert "\u4e2d\u6587" in safe_open_text(source, no_cookie)
    broken = source / "invalid_bytes.py"
    broken.write_bytes(b"# coding: utf-8\n# \xff\nX=4\n")
    assert "\ufffd" in safe_open_text(source, broken)
    (source / "valid.py").write_text("def f():\n\tprint 1\n        return 2\n", encoding="utf-8")
    (source / "syntax_failure.py").write_text("def (:\n    pass\n", encoding="utf-8")
    folder = td / "resume"
    a = DependencyParser(str(source), use_gitignore=False)
    a.checkpoint_dir = folder
    first = a.parse_repository()
    assert any(n.name == "f" for n in first.values())
    assert any(n.relative_path == "wrong_cookie.py" and "\u6211\u4eec" in n.source_code for n in first.values())
    assert any(n.relative_path == "syntax_failure.py" and n.component_type == "file" for n in first.values())
    assert wrong.read_bytes() == raw
    path = folder / "graph.jsonl.gz"
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        header = json.loads(stream.readline())
    assert len(header["syntax_failures"]) == 1, header
    assert "syntax_failure.py" in header["syntax_failures"][0]["file"]
    b = DependencyParser(str(source), use_gitignore=False)
    b.checkpoint_dir = folder
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected full analysis after deterministic syntax failure")
    b.analysis_service._analyze_call_graph = forbidden
    assert set(b.parse_repository()) == set(first)
    # Manual retry of incomplete graphs reuses the previous file-level cache.
    os.environ["CODEWIKI_RETRY_INCOMPLETE_GRAPH"] = "1"
    c = DependencyParser(str(source), use_gitignore=False)
    c.checkpoint_dir = folder
    assert set(c.parse_repository()) == set(first)
    report = json.loads((folder / "python27-report.json").read_text(encoding="utf-8"))
    assert report["cached"] >= 1, report
    del os.environ["CODEWIKI_RETRY_INCOMPLETE_GRAPH"]
    # A fixed source invalidates the graph automatically.
    (source / "syntax_failure.py").write_text("def fixed():\n    return 1\n", encoding="utf-8")
    d = DependencyParser(str(source), use_gitignore=False)
    d.checkpoint_dir = folder
    assert any(n.name == "fixed" for n in d.parse_repository().values())
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        assert not json.loads(stream.readline())["syntax_failures"]
    # Explicit injected retention failure must not abort, or silently publish a complete snapshot.
    from codewiki.src.be.dependency_analyzer import ast_parser
    old_read = ast_parser.safe_open_text
    def fail_read(base, target, *args, **kwargs):
        if target.name == "wrong_cookie.py":
            raise UnicodeDecodeError("utf-8", b"\xce", 0, 1, "injected")
        return old_read(base, target, *args, **kwargs)
    ast_parser.safe_open_text = fail_read
    path.unlink()
    e = DependencyParser(str(source), use_gitignore=False)
    e.checkpoint_dir = folder
    assert e.parse_repository()
    assert len(e.retention_failures) == 1, e.retention_failures
    assert not path.exists()
    ast_parser.safe_open_text = old_read
print("V6 wrong encoding cookie, GBK/GB18030, unknown codec, invalid bytes, source immutability, syntax-failure graph reuse, selective retry, invalidation and retention fault injection passed")
