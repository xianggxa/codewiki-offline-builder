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

# Python 2 uses eight-column tab stops and permits mixed indentation unless -tt.
# Normalize only leading indentation outside multi-line string tokens.
edit(helper_path, "def _parse(source, filename):", '''def _normalize_legacy_indentation(source):
    if not re.search(r"(?m)^[ \\t\\f]*\\t", source):
        return source
    import io
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        from lib2to3.pgen2 import tokenize as legacy_tokenize
        from lib2to3.pgen2 import token

    protected = set()
    text = source if source.endswith("\\n") else source + "\\n"
    # The Python 2 grammar tokenizer recognizes ur strings, backticks, etc.
    # Invalid dedentation still raises; do not guess the intended block.
    for kind, value, start, end, _ in legacy_tokenize.generate_tokens(io.StringIO(text).readline):
        if kind == token.STRING and end[0] > start[0]:
            protected.update(range(start[0] + 1, end[0] + 1))

    lines = source.split("\\n")
    for index, line in enumerate(lines):
        if index + 1 in protected:
            continue
        prefix = re.match(r"[ \\t\\f]*", line).group()
        if "\\t" not in prefix:
            continue
        if "\\f" in prefix:
            # Formfeed resets indentation width in the Python tokenizer.
            head, tail = prefix.rsplit("\\f", 1)
            prefix = head + "\\f" + tail.expandtabs(8)
        else:
            prefix = prefix.expandtabs(8)
        old = re.match(r"[ \\t\\f]*", line).end()
        lines[index] = prefix + line[old:]
    return "\\n".join(lines)


def _parse(source, filename):''')
edit(helper_path, '''            with _lock:
                converted = str(_get_tool().refactor_string(
                    source + ("" if source.endswith("\\n") else "\\n"), name))
            tree = _restore_lines(_parse(converted, name), source, converted)''', '''            normalized = _normalize_legacy_indentation(source)
            if isinstance(original, TabError) and normalized != source:
                try:
                    tree = _parse(normalized, name)
                except SyntaxError:
                    pass
                else:
                    _record("converted", filename)
                    return tree
            with _lock:
                converted = str(_get_tool().refactor_string(
                    normalized + ("" if normalized.endswith("\\n") else "\\n"), name))
            try:
                tree = _parse(converted, name)
            except TabError:
                converted = _normalize_legacy_indentation(converted)
                tree = _parse(converted, name)
            tree = _restore_lines(tree, source, converted)''')
# A normal per-file syntax failure should not print the same full traceback twice.
edit(graph, '''        except Exception:
            if self.python_checkpoint:
                self.python_checkpoint.failures += 1
            logger.exception(f"Failed to analyze Python file {file_path}")''', '''        except SyntaxError as exc:
            if self.python_checkpoint:
                self.python_checkpoint.failures += 1
            logger.debug("Python file not cached after syntax failure: %s: %s", file_path, exc)
        except Exception:
            if self.python_checkpoint:
                self.python_checkpoint.failures += 1
            logger.exception(f"Failed to analyze Python file {file_path}")''')
v5 = commit("v5")
for name, parent in (("codewiki-v5.patch", base), ("codewiki-v2-to-v5.patch", v2_head),
                     ("codewiki-v3-to-v5.patch", v3_head), ("codewiki-v4-to-v5.patch", v4_head)):
    patch = out / name
    patch.write_bytes(run("diff", "--binary", "--full-index", parent, v5))
    run("reset", "--hard", parent)
    run("apply", "--check", str(patch))
    run("apply", str(patch))
    run("add", ".")
    assert run("diff", "--cached", v5) == b"", name
    run("reset", "--hard", v5)
for path in (*files, helper_path, retry_path, checkpoint_path):
    shutil.copyfile(work / path, site / path)
    compile((site / path).read_bytes(), str(site / path), "exec")
sys.path.insert(0, str(site))

import ast
from codewiki.src.be.dependency_analyzer.analyzers.python27_compat import parse_compatible, _normalize_legacy_indentation
from codewiki.src.be.dependency_analyzer.analyzers.python import analyze_python_file
from codewiki.src.be.dependency_analyzer.ast_parser import DependencyParser
cases = [
    "def f():\n\tvalue = 1\n        return value\n",
    "def f():\n        if True:\n\t\treturn 1\n                return 2\n",
    "def f():\n\tprint 1\n        exec 'x=1' in globals(), locals()\n\treturn 1\n",
    "def f():\n\tvalue = '''alpha\n\tbeta\n\tgamma'''\n        return value\n",
    "def f():\n\tvalue = ur'''alpha\n\tbeta\n\tgamma'''\n        return value\n",
    "def f():\n\tvalue = 'alpha\\\n\tbeta'\n        return value\n",
    "def f():\n\tvalue = (\n\t\t1,\n        2)\n        return value\n",
]
for i, source in enumerate(cases):
    tree = parse_compatible(source, f"mixed_{i}.py")
    assert tree.body[0].name == "f"
    assert tree.body[0].lineno == 1
    assert tree.body[0].end_lineno == len(source.splitlines()), i
    normalized = _normalize_legacy_indentation(source)
    assert len(normalized.splitlines()) == len(source.splitlines())
    if i in (3,4,5):
        assert "\tbeta" in normalized, repr(normalized)
    nodes, edges, _ = analyze_python_file(f"mixed_{i}.py", source, strict=True)
    assert any(n.name == "f" for n in nodes), i
assert parse_compatible(cases[3]).body[0].body[0].value.value == "alpha\n\tbeta\n\tgamma"
assert parse_compatible(cases[5]).body[0].body[0].value.value == "alpha\tbeta"
try:
    parse_compatible("def f():\n\treturn 1\n   return 2\n")
except SyntaxError:
    pass
else:
    raise AssertionError("Invalid dedent must not be silently accepted")
assert ast.dump(parse_compatible("def f():\n\treturn 1\n")) == ast.dump(ast.parse("def f():\n\treturn 1\n"))
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    source = td / "source"
    source.mkdir()
    p = source / "StrFileToPDFFile.py"
    p.write_text(cases[2], encoding="utf-8")
    folder = td / "resume"
    a = DependencyParser(str(source), use_gitignore=False)
    a.checkpoint_dir = folder
    assert any(x.name == "f" for x in a.parse_repository().values())
    assert (folder / "graph.jsonl.gz").is_file()
    assert p.read_text(encoding="utf-8") == cases[2]
print("V5 mixed indentation, legacy syntax, literal preservation, line mapping, invalid dedent, source immutability and checkpoint tests passed")
