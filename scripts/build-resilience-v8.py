"""Build incremental V8 against byte-verified V7 source."""
import os, sys, pathlib, subprocess, tempfile, shutil, re, hashlib
root = pathlib.Path("upstream").resolve()
patch = pathlib.Path("v7/codewiki-v7.patch").resolve()
out = pathlib.Path("output").resolve()
out.mkdir(exist_ok=True)
work = pathlib.Path(tempfile.mkdtemp())
paths = ["codewiki/src/be/resilient_http.py", "codewiki/src/be/cluster_modules.py"]
def run(*args):
    return subprocess.check_output(["git", *args], cwd=work)
def commit(name):
    run("add", ".")
    run("-c","user.name=CodeWiki","-c","user.email=patch@example.invalid","commit","-qm",name)
    return run("rev-parse","HEAD").decode().strip()
def blob(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
raw_patch=patch.read_bytes()
sections={}
for m in re.finditer(rb"(?m)^diff --git a/(\S+) b/(\S+)\r?$",raw_patch):
    name=m.group(1).decode()
    if name in paths:
        end=raw_patch.find(b"\ndiff --git ",m.end())
        section=raw_patch[m.start():end+1 if end!=-1 else len(raw_patch)]
        match=re.search(rb"(?m)^index ([a-f0-9]{40})\.\.([a-f0-9]{40})",section)
        assert match,name
        sections[name]=match.groups()
assert set(sections)==set(paths)
for name,(old,new) in sections.items():
    if old==b"0"*40:
        continue
    data=(root/name).read_bytes()
    lf=data.replace(b"\r\n",b"\n")
    for candidate in (data,lf,lf.replace(b"\n",b"\r\n")):
        if blob(candidate).encode()==old:
            p=work/name
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(candidate)
            break
    else:
        raise RuntimeError("Original source hash mismatch: "+name)
run("init","-q")
run("config","core.autocrlf","false")
commit("original files")
args=["--include="+name for name in paths]
run("apply","--check",*args,str(patch))
run("apply",*args,str(patch))
for name,(_,expected) in sections.items():
    assert blob((work/name).read_bytes()).encode()==expected, name
v7=commit("verified V7")
retry=paths[0]
cluster=paths[1]
def edit(path,old,new,count=1):
    p=work/path
    data=p.read_bytes()
    eol=b"\r\n" if b"\r\n" in data else b"\n"
    old,new=[s.encode().replace(b"\n",eol) for s in (old,new)]
    assert data.count(old)==count,(path,data.count(old),old)
    p.write_bytes(data.replace(old,new))

edit(retry,"class RetryClient(httpx.Client):",'''def is_unparseable_json_body(value):
    # Match the specific gateway failure, not arbitrary HTTP 400 errors.
    if isinstance(value, dict):
        error = value.get("error", value)
        if isinstance(error, dict):
            value = error.get("message", "")
        else:
            value = error
    return isinstance(value, str) and "unparseable json body" in value.casefold()


def _bad_json_reason(request, response):
    if response.status_code != 400 or not _is_buffered_chat(request):
        return None
    try:
        value = response.json()
    except (ValueError, UnicodeError):
        value = response.text[:4096]
    if is_unparseable_json_body(value):
        return "HTTP 400 unparseable json body"
    return None


class RetryClient(httpx.Client):''')
# Track a separate bounded 400 retry count, independent of transport retry count.
edit(retry,"        attempt = 0\n        while True:", "        attempt = 0\n        bad_json_retries = 0\n        while True:",count=2)
edit(retry,'''                if reason is None and response.status_code in RETRY_STATUS:
                    reason = f"HTTP {response.status_code}"''','''                if reason is None and response.status_code in RETRY_STATUS:
                    reason = f"HTTP {response.status_code}"
                if response.status_code == 400 and _is_buffered_chat(request):
                    response.read()
                    reason = _bad_json_reason(request, response)
                    if reason is not None:
                        if bad_json_retries >= int(_number("CODEWIKI_BAD_JSON_RETRIES", 2)):
                            return response
                        bad_json_retries += 1
                        log.warning("Gateway could not parse chat JSON: body=%d bytes, retry=%d",
                                    len(request.content), bad_json_retries)''',count=2)
# The async branch must not call synchronous read.
p=work/retry
data=p.read_bytes()
a=data.index(b"class AsyncRetryClient")
tail=data[a:].replace(b"                    response.read()",b"                    await response.aread()")
p.write_bytes(data[:a]+tail)
edit(retry,'''                    if response.status_code in RETRY_STATUS:
                        return response''','''                    if response.status_code in RETRY_STATUS or response.status_code == 400:
                        return response''',count=2)

# Preserve existing batch prompt/fingerprint exactly for the unsplit path.
edit(cluster,"def _cluster_via_llm(","def _cluster_via_llm_once(")
edit(cluster,"def _merge_module_trees(",'''def _cluster_via_llm(
    leaf_nodes, components, config, current_module_tree, current_module_name,
    module_label, completer, *, prompt=None, _depth=0, _split_cache=None,
    _split_scope=None,
):
    from openai import BadRequestError
    from codewiki.src.be.resilient_http import is_unparseable_json_body
    import hashlib
    if prompt is None:
        potential, _ = format_potential_core_components(leaf_nodes, components)
        prompt = format_cluster_prompt(potential, current_module_tree, current_module_name)
    fingerprint = None
    if _split_cache is not None:
        fingerprint = clustering_request_fingerprint(config, prompt)
        cached = _split_cache.lookup(_split_scope, 1, leaf_nodes, request_fingerprint=fingerprint)
        if cached is not None:
            logger.info("Recovered split clustering result: %s", module_label)
            return cached
    try:
        result = _cluster_via_llm_once(
            leaf_nodes, components, config, current_module_tree, current_module_name,
            module_label, completer, prompt=prompt,
        )
    except BadRequestError as exc:
        if not (is_unparseable_json_body(getattr(exc, "body", None))
                or is_unparseable_json_body(str(exc))):
            raise
        if len(leaf_nodes) <= 1 or _depth >= 6:
            logger.error("Gateway JSON failure persists for %s (%d candidates); "
                         "retaining checkpoints and stopping rather than silently losing coverage",
                         module_label, len(leaf_nodes))
            raise
        logger.warning("Splitting rejected clustering request: %s (%d candidates)",
                       module_label, len(leaf_nodes))
        child_cache = _split_cache
        child_scope = _split_scope
        if child_cache is None and getattr(config, "cluster_batch_cache", True) and config.docs_dir:
            child_cache = ClusterBatchCache(config.docs_dir)
            # Scope identity includes original prompt and routing; use existing
            # cache schema without changing parent batch keys.
            child_scope = "__v8_split__/" + clustering_request_fingerprint(config, prompt)
        mid = len(leaf_nodes) // 2
        result = {}
        for i, part in enumerate((leaf_nodes[:mid], leaf_nodes[mid:]), 1):
            partial = _cluster_via_llm(
                part, components, config, current_module_tree, current_module_name,
                f"{module_label} split {i}/2", completer,
                _depth=_depth + 1, _split_cache=child_cache, _split_scope=child_scope,
            )
            if not partial:
                # Keep existing fallback behavior for invalid model output.
                # Successful sibling checkpoints remain available.
                return {}
            _merge_module_trees(result, partial)
    if result and _split_cache is not None:
        _split_cache.store(_split_scope, 1, leaf_nodes, result, request_fingerprint=fingerprint)
    return result


def _merge_module_trees(''')
# Child cache and parent cache are separate instances of the same JSON store.
# Reload parent cache from disk before storing parent to avoid overwriting children.
edit(cluster,'''            if batch_cache is not None and partial:
                batch_cache.store(''','''            if batch_cache is not None and partial:
                batch_cache._load()
                batch_cache.store(''')
# Reopen child cache after a nested split writes with another instance.
# All recursion shares child_cache, so no concurrent writers in this path.
v8=commit("V8")
dest=out/"codewiki-v7-to-v8.patch"
dest.write_bytes(run("diff","--binary","--full-index",v7,v8))
run("reset","--hard",v7)
run("apply","--check",str(dest))
run("apply",str(dest))
run("add",".")
assert run("diff","--cached",v8)==b""
for name in paths:
    compile((work/name).read_bytes(),name,"exec")
    shutil.copyfile(work/name,root/name)
sys.path.insert(0,str(root))
# Test actual HTTP client with the original installed dependency versions.
import asyncio, httpx
from openai import OpenAI, AsyncOpenAI, BadRequestError
from codewiki.src.be.resilient_http import RetryClient, AsyncRetryClient
os.environ["CODEWIKI_API_RETRY_DELAY"]="0.1"
os.environ["CODEWIKI_API_RETRY_MAX_DELAY"]="0.1"
os.environ["CODEWIKI_BAD_JSON_RETRIES"]="2"
os.environ["CODEWIKI_API_MAX_RETRIES"]="0"
args={"model":"test","messages":[{"role":"user","content":"test"}]}
url="https://example.invalid/v1"
good={"id":"test","object":"chat.completion","created":1,"model":"test","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}]}
def sync_test():
    calls=[]
    def mock(req):
        calls.append(req.content)
        return httpx.Response(400,text="unparseable json body") if len(calls)<3 else httpx.Response(200,json=good)
    with OpenAI(base_url=url,api_key="test",max_retries=0,http_client=RetryClient(transport=httpx.MockTransport(mock))) as c:
        assert c.chat.completions.create(**args).choices[0].message.content=="OK"
    assert len(calls)==3 and len(set(calls))==1
    for body,expected in [("unparseable json body",3),("context_length_exceeded",1)]:
        calls.clear()
        def bad(req):
            calls.append(1)
            return httpx.Response(400,json={"error":{"message":body}})
        with OpenAI(base_url=url,api_key="test",max_retries=0,http_client=RetryClient(transport=httpx.MockTransport(bad))) as c:
            try: c.chat.completions.create(**args)
            except BadRequestError: pass
            else: raise AssertionError("Expected 400")
        assert len(calls)==expected,(body,calls)
async def async_test():
    calls=[]
    async def mock(req):
        calls.append(req.content)
        return httpx.Response(400,text="unparseable json body") if len(calls)<3 else httpx.Response(200,json=good)
    async with AsyncOpenAI(base_url=url,api_key="test",max_retries=0,http_client=AsyncRetryClient(transport=httpx.MockTransport(mock))) as c:
        assert (await c.chat.completions.create(**args)).choices[0].message.content=="OK"
    assert len(calls)==3 and len(set(calls))==1
sync_test()
asyncio.run(async_test())
# Isolate the real clustering wrapper from heavyweight analyzer imports.
import ast, types, logging
from codewiki.src.be.resilient_http import is_unparseable_json_body
tree=ast.parse((root/cluster).read_text(encoding="utf-8"))
wrapper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="_cluster_via_llm")
ns={"logger":logging.getLogger("test")}
exec(compile(ast.Module(body=[wrapper],type_ignores=[]),cluster,"exec"),ns)
seen=[]
saved={}
class Cache:
    def __init__(self,*args): pass
    def lookup(self,scope,index,ids,request_fingerprint): return saved.get((scope,tuple(ids),request_fingerprint))
    def store(self,scope,index,ids,result,request_fingerprint): saved[(scope,tuple(ids),request_fingerprint)]=result
def once(ids, *args, **kwargs):
    seen.append(tuple(ids))
    if len(ids)>2:
        request=httpx.Request("POST",url+"/chat/completions")
        response=httpx.Response(400,request=request)
        raise BadRequestError("unparseable json body",response=response,body="unparseable json body")
    return {ids[0]:{"components":ids}}
ns.update(_cluster_via_llm_once=once,format_potential_core_components=lambda ids,c:(",".join(ids),""),
          format_cluster_prompt=lambda p,*args:p,clustering_request_fingerprint=lambda c,p:p,
          ClusterBatchCache=Cache,_merge_module_trees=lambda a,b:a.update(b))
config=types.SimpleNamespace(docs_dir="test",cluster_batch_cache=True)
wrapper=ns["_cluster_via_llm"]
ids=["a","b","c","d"]
result=wrapper(ids,{},config,{},None,"root batch 1",None,prompt="a,b,c,d")
assert sorted(x for v in result.values() for x in v["components"])==ids
assert seen==[tuple(ids),("a","b"),("c","d")]
seen.clear()
assert wrapper(ids,{},config,{},None,"root batch 1",None,prompt="a,b,c,d")==result
assert seen==[tuple(ids)]
print("V8 original/V7 blob verification, incremental patch apply, bounded HTTP 400 sync/async retries, nonretryable 400, adaptive split and child cache recovery passed")
