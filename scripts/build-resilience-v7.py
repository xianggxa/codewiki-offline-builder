import os, sys, pathlib, subprocess, tempfile, shutil, json, re
root = pathlib.Path(os.environ["PORTABLE"])
site = root / "python" / "Lib" / "site-packages"
work = pathlib.Path(tempfile.mkdtemp())
out = pathlib.Path.cwd() / "output"
out.mkdir()
git = str(root / "git" / "cmd" / "git.exe")
v6_patch = pathlib.Path.cwd() / "v6" / "codewiki-v6.patch"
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

run("apply", "--check", str(v6_patch))
run("apply", str(v6_patch))
v6_head = commit("v6")
def edit(path, old, new, count=1):
    p = work / path
    raw = p.read_bytes()
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    old, new = [s.encode().replace(b"\n", eol) for s in (old,new)]
    if raw.count(old) != count:
        raise RuntimeError(f"Expected {count} anchors in {path}, found {raw.count(old)}: {old!r}")
    p.write_bytes(raw.replace(old,new))


# Inspect buffered, non-streaming OpenAI chat responses BEFORE the SDK parses
# them. Keep retry policy at request granularity, not whole agent/cluster.
edit(retry_path, "import logging\n", "import logging\nimport json\n")
edit(retry_path, "class RetryClient(httpx.Client):", '''def _is_buffered_chat(request):
    if request.method != "POST" or not request.url.path.rstrip("/").endswith("/chat/completions"):
        return False
    try:
        payload = json.loads(request.content)
        return isinstance(payload, dict) and not payload.get("stream", False)
    except (ValueError, TypeError, httpx.RequestNotRead):
        return False


def _embedded_error_status(body):
    error = body.get("error")
    if not error:
        return None
    fields = error if isinstance(error, dict) else {}
    for value in (fields.get("status_code"), fields.get("status"), body.get("status_code"), fields.get("code")):
        try:
            status = int(value)
        except (ValueError, TypeError, OverflowError):
            continue
        if 400 <= status <= 599:
            return status
    # Do not search free-text messages for these substrings or log raw bodies.
    code = str(fields.get("code") or fields.get("type") or "").lower()
    if code in {"invalid_api_key", "authentication_error", "unauthorized"}:
        return 401
    if code in {"permission_denied", "permission_error", "forbidden"}:
        return 403
    if code in {"model_not_found", "not_found"}:
        return 404
    if code in {"invalid_request_error", "invalid_request", "context_length_exceeded",
                "unsupported_parameter", "invalid_parameter", "invalid_argument", "bad_request"}:
        return 400
    if code in {"insufficient_quota", "billing_hard_limit_reached"}:
        return 402
    if code in {"rate_limit_exceeded", "rate_limit_error", "too_many_requests"}:
        return 429
    return 502


def _invalid_chat_reason(response):
    """Return a retry reason, or None for a valid reply / explicit permanent error."""
    try:
        body = response.json()
    except (ValueError, UnicodeError):
        return "invalid JSON in HTTP 2xx chat response"
    if not isinstance(body, dict):
        return "chat response is not a JSON object"
    status = _embedded_error_status(body)
    if status is not None:
        # Preserve original body/request for OpenAI SDK's normal error handling.
        response.status_code = status
        return f"embedded HTTP {status}" if status in RETRY_STATUS else None
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        return "missing/null/empty choices in HTTP 2xx chat response"
    for choice in choices:
        if not isinstance(choice, dict):
            return "invalid choice object"
        message = choice.get("message")
        if not isinstance(message, dict):
            return "missing/null message in choice"
        content = message.get("content")
        tools = message.get("tool_calls")
        function = message.get("function_call")
        if content is not None and not isinstance(content, str):
            return "invalid chat message content type"
        if tools is not None and (not isinstance(tools, list) or any(not isinstance(t, dict) for t in tools)):
            return "invalid tool_calls type"
        if function is not None and not isinstance(function, dict):
            return "invalid function_call type"
        # Tool-only, refusal, and explicit token-limit/filter results are not
        # outages. Let the application handle them rather than retry forever.
        if (not content or not content.strip()) and not tools and not function and not message.get("refusal"):
            if choice.get("finish_reason") not in ("length", "content_filter"):
                return "empty chat content without tool calls"
    return None


def _exhausted(request, response, reason):
    status = response.status_code
    response.close()
    raise httpx.RemoteProtocolError(
        f"LLM returned unusable response after configured retry limit (HTTP {status}): {reason}",
        request=request,
    )


class RetryClient(httpx.Client):''')
edit(retry_path, '''                response = super().send(request, *args, **kwargs)
            except httpx.TransportError as exc:
                if not (_transient(exc) and _replayable(request) and _can_retry(attempt)):
                    raise
                reason = type(exc).__name__
            else:
                if response.status_code not in RETRY_STATUS or not _replayable(request) or not _can_retry(attempt):
                    return response
                reason = f"HTTP {response.status_code}"''', '''                response = super().send(request, *args, **kwargs)
                reason = None
                if 200 <= response.status_code < 300 and _is_buffered_chat(request):
                    response.read()
                    reason = _invalid_chat_reason(response)
                if reason is None and response.status_code in RETRY_STATUS:
                    reason = f"HTTP {response.status_code}"
            except httpx.TransportError as exc:
                if response is not None:
                    response.close()
                    response = None
                if not (_transient(exc) and _replayable(request) and _can_retry(attempt)):
                    raise
                reason = type(exc).__name__
            else:
                if reason is None or not _replayable(request):
                    return response
                if not _can_retry(attempt):
                    if response.status_code in RETRY_STATUS:
                        return response
                    _exhausted(request, response, reason)''')
edit(retry_path, '''                response = await super().send(request, *args, **kwargs)
            except httpx.TransportError as exc:
                if not (_transient(exc) and _replayable(request) and _can_retry(attempt)):
                    raise
                reason = type(exc).__name__
            else:
                if response.status_code not in RETRY_STATUS or not _replayable(request) or not _can_retry(attempt):
                    return response
                reason = f"HTTP {response.status_code}"''', '''                response = await super().send(request, *args, **kwargs)
                reason = None
                if 200 <= response.status_code < 300 and _is_buffered_chat(request):
                    await response.aread()
                    reason = _invalid_chat_reason(response)
                if reason is None and response.status_code in RETRY_STATUS:
                    reason = f"HTTP {response.status_code}"
            except httpx.TransportError as exc:
                if response is not None:
                    await response.aclose()
                    response = None
                if not (_transient(exc) and _replayable(request) and _can_retry(attempt)):
                    raise
                reason = type(exc).__name__
            else:
                if reason is None or not _replayable(request):
                    return response
                if not _can_retry(attempt):
                    if response.status_code in RETRY_STATUS:
                        return response
                    await response.aclose()
                    raise httpx.RemoteProtocolError(
                        f"LLM returned unusable response after configured retry limit: {reason}",
                        request=request,
                    )''')
# Defense in depth: even an alternate backend or directly injected completion
# cannot cause the original opaque None[0] crash.
edit(llm, '''    choice = response.choices[0]
    content = choice.message.content''', '''    choices = getattr(response, "choices", None)
    if not isinstance(choices, list) or not choices:
        raise ValueError(f"Invalid LLM response from {model}: missing/null/empty choices")
    choice = choices[0]
    message = getattr(choice, "message", None)
    if message is None:
        raise ValueError(f"Invalid LLM response from {model}: missing choice message")
    content = getattr(message, "content", None)''')
def edit_function(path, name, next_name, old, new):
    p = work / path
    raw = p.read_bytes()
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    start = raw.index(("def " + name + "(").encode())
    end = raw.index(("def " + next_name + "(").encode(), start)
    section = raw[start:end]
    old, new = [value.encode().replace(b"\n", eol) for value in (old, new)]
    if section.count(old) != 1:
        raise RuntimeError(f"Expected one anchor in {path}:{name}, found {section.count(old)}")
    p.write_bytes(raw[:start] + section.replace(old, new) + raw[end:])

# Keep existing batch keys and prompts unchanged; progress visible during retries.
edit_function(cluster, '_cluster_via_llm', '_merge_module_trees', '    if completer is not None:\n        response = completer(prompt)', '''    import time
    started = time.monotonic()
    logger.info("LLM clustering request started: %s, %d candidates, %d prompt chars",
                module_label, len(leaf_nodes), len(prompt))
    if completer is not None:
        response = completer(prompt)''')
edit_function(cluster, '_cluster_via_llm', '_merge_module_trees', '''        response = call_llm(prompt, config, model=config.cluster_model)

    if not response:''', '''        response = call_llm(prompt, config, model=config.cluster_model)
    logger.info("LLM clustering response received: %s, %.1fs, %d chars",
                module_label, time.monotonic() - started, len(response or ""))

    if not response:''')
edit(cluster, '''                    _merge_module_trees(module_tree, cached)
                    continue''', '''                    _merge_module_trees(module_tree, cached)
                    logger.info("Clustering progress: %s restored from cache", batch_label)
                    continue''')
edit(cluster, '''            _merge_module_trees(module_tree, partial)
        if batch_cache is not None:''', '''            _merge_module_trees(module_tree, partial)
            logger.info("Clustering progress: %s processed", batch_label)
        if batch_cache is not None:''')
v7 = commit("v7")
for name, parent in (("codewiki-v7.patch", base), ("codewiki-v6-to-v7.patch", v6_head)):
    patch = out / name
    patch.write_bytes(run("diff", "--binary", "--full-index", parent, v7))
    run("reset", "--hard", parent)
    run("apply", "--check", str(patch))
    run("apply", str(patch))
    run("add", ".")
    assert run("diff", "--cached", v7) == b"", name
    run("reset", "--hard", v7)
for path in (*files, helper_path, retry_path, checkpoint_path):
    shutil.copyfile(work / path, site / path)
    compile((site / path).read_bytes(), str(site / path), "exec")
sys.path.insert(0, str(site))

# Exercise the actual bundled OpenAI SDK, rather than just calling validators.
import asyncio, httpx, logging, types
from openai import OpenAI, AsyncOpenAI, AuthenticationError, APIConnectionError
from codewiki.src.be.resilient_http import RetryClient, AsyncRetryClient
from codewiki.src.be.llm_services import _extract_content
logging.basicConfig(level=logging.INFO)
os.environ["CODEWIKI_API_RETRY_DELAY"] = "0.1"
os.environ["CODEWIKI_API_RETRY_MAX_DELAY"] = "0.1"
os.environ["CODEWIKI_API_MAX_RETRIES"] = "0"
good = {"id":"chatcmpl-test","object":"chat.completion","created":1,"model":"test",
        "choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}],
        "usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}
null_choices = dict(good, choices=None)
bad_payloads = [null_choices, dict(good, choices=[]), {}, {"choices":[None]},
                {"choices":[{"message":None}]},
                {"choices":[{"message":{"content":None},"finish_reason":"stop"}]},
                {"error":{"code":"rate_limit_exceeded"}},
                {"error":{"code":"service_unavailable"}}]
args = {"model":"test","messages":[{"role":"user","content":"Reply OK"}]}
url = "https://example.invalid/v1"
def exercise_sync():
    replies = iter(bad_payloads + [good])
    requests = []
    def mock(request):
        requests.append(request.content)
        return httpx.Response(200, json=next(replies))
    with OpenAI(base_url=url, api_key="test", max_retries=0,
                http_client=RetryClient(transport=httpx.MockTransport(mock))) as client:
        assert client.chat.completions.create(**args).choices[0].message.content == "OK"
    assert len(requests) == len(bad_payloads)+1
    assert all(x == requests[0] for x in requests)
    attempts = []
    def denied(request):
        attempts.append(1)
        return httpx.Response(200, json={"error":{"code":"invalid_api_key","message":"bad token"}})
    with OpenAI(base_url=url, api_key="test", max_retries=0,
                http_client=RetryClient(transport=httpx.MockTransport(denied))) as client:
        try:
            client.chat.completions.create(**args)
        except AuthenticationError:
            pass
        else:
            raise AssertionError("embedded authentication error not classified")
    assert len(attempts) == 1
    attempts.clear()
    os.environ["CODEWIKI_API_MAX_RETRIES"] = "2"
    def invalid(request):
        attempts.append(1)
        return httpx.Response(200, json=null_choices)
    with OpenAI(base_url=url, api_key="test", max_retries=0,
                http_client=RetryClient(transport=httpx.MockTransport(invalid))) as client:
        try:
            client.chat.completions.create(**args)
        except APIConnectionError:
            pass
        else:
            raise AssertionError("retry limit ignored")
    assert len(attempts) == 3, attempts
    os.environ["CODEWIKI_API_MAX_RETRIES"] = "0"

async def exercise_async():
    calls = []
    tool_reply = dict(good, choices=[{"index":0,"finish_reason":"tool_calls",
        "message":{"role":"assistant","content":None,"tool_calls":[
            {"id":"call_1","type":"function","function":{"name":"read_file","arguments":"{}"}}]}}])
    replies = iter([null_choices, "bad json", tool_reply])
    async def mock(request):
        calls.append(request.content)
        data = next(replies)
        return httpx.Response(200, text=data) if isinstance(data,str) else httpx.Response(200,json=data)
    async with AsyncOpenAI(base_url=url, api_key="test",max_retries=0,
               http_client=AsyncRetryClient(transport=httpx.MockTransport(mock))) as client:
        result = await client.chat.completions.create(**args)
        assert result.choices[0].message.tool_calls[0].function.name == "read_file"
    assert len(calls) == 3 and len(set(calls)) == 1

exercise_sync()
asyncio.run(exercise_async())
# Normal length-truncated empty response is not treated as server outage.
for payload in (dict(good, choices=[{"index":0,"finish_reason":"length",
                        "message":{"role":"assistant","content":None}}]), good):
    with RetryClient(transport=httpx.MockTransport(lambda r: httpx.Response(200,json=payload))) as c:
        assert c.post(url+"/chat/completions",json=args).status_code == 200
try:
    _extract_content(types.SimpleNamespace(choices=None, usage=None, model="test"), "test")
except ValueError as exc:
    assert "choices" in str(exc)
else:
    raise AssertionError("extractor accepted invalid response")
# Test endpoint scoping: /models and streaming replies must not be interpreted
# as buffered chat completions.
with RetryClient(transport=httpx.MockTransport(lambda r: httpx.Response(200,json={"data":[]}))) as c:
    assert c.get(url+"/models").status_code == 200
    assert c.post(url+"/chat/completions",json=dict(args,stream=True)).status_code == 200
print("V7 OpenAI SDK sync/async malformed-response recovery, embedded auth error, retry cap, tool calls, length and endpoint scoping passed")
