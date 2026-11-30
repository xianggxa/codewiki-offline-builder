param([string]$OutputDir="$PSScriptRoot\dist",[string]$CodeWikiRef='main')
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$root=Join-Path $env:RUNNER_TEMP 'CodeWiki-Offline-Windows-x64'
New-Item -ItemType Directory -Force $root,$OutputDir | Out-Null
function Run($exe,[string[]]$a){ & $exe @a; if($LASTEXITCODE -ne 0){throw "Failed: $exe ($LASTEXITCODE)"} }
function Asset($repo,$pattern){
 $r=Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest"
 $a=@($r.assets | Where-Object {$_.name -match $pattern})
 if($a.Count -ne 1){throw "Asset count $($a.Count): $pattern"}
 $f=Join-Path $env:RUNNER_TEMP $a[0].name
 Invoke-WebRequest -UseBasicParsing $a[0].browser_download_url -OutFile $f
 return $f
}
$p=Asset 'astral-sh/python-build-standalone' '^cpython-3\.12\.\d+\+\d+-x86_64-pc-windows-msvc-install_only\.tar\.gz$'
Run tar.exe @('-xzf',$p,'-C',$root)
$py="$root\python\python.exe"
$n=@(Invoke-RestMethod 'https://nodejs.org/dist/index.json' | Where-Object {$_.version -match '^v22\.'} | Select-Object -First 1)[0].version
$name="node-$n-win-x64"
$f="$env:RUNNER_TEMP\$name.zip"
Invoke-WebRequest -UseBasicParsing "https://nodejs.org/dist/$n/$name.zip" -OutFile $f
Expand-Archive $f $root
Rename-Item "$root\$name" nodejs
$g=Asset 'git-for-windows/git' '^MinGit-\d+\.\d+\.\d+(?:\.\d+)?-64-bit\.zip$'
Expand-Archive $g "$root\git"
$env:PATH="$root\python;$root\python\Scripts;$root\nodejs;$root\git\cmd;$env:PATH"
$env:PYTHONNOUSERSITE='1'
$src="$env:RUNNER_TEMP\codewiki-source"
Run git @('clone','https://github.com/FSoft-AI4Code/CodeWiki.git',$src)
Run git @('-C',$src,'checkout','--detach',$CodeWikiRef)
Run $py @('-m','pip','install','--upgrade','pip','setuptools','wheel')
Run $py @('-m','pip','install','--no-cache-dir',$src)
Run $py @('-m','pip','check')
New-Item -ItemType Directory -Force "$root\cache\tiktoken","$root\cache\grammars" | Out-Null
@'
import os, sys
from pathlib import Path
root=Path(__file__).resolve().parent
os.environ.update(TIKTOKEN_CACHE_DIR=str(root/'cache'/'tiktoken'),MERMAID_VALIDATE='0',OTEL_SDK_DISABLED='true',LOGFIRE_SEND_TO_LOGFIRE='false',LITELLM_LOCAL_MODEL_COST_MAP='True')
import tree_sitter_language_pack as t
langs=['dart','go','javascript','lean','typescript','vue','zig']
t.configure(t.PackConfig(cache_dir=str(root/'cache'/'grammars')))
if len(sys.argv)==2 and sys.argv[1] in ('--portable-preload','--portable-check'):
    import tiktoken
    if sys.argv[1]=='--portable-preload':
        t.download(langs)
    else:
        def guard(event,args):
            if event in ('socket.connect','socket.getaddrinfo'):
                raise RuntimeError('Unexpected network: '+event)
        sys.addaudithook(guard)
    for lang in langs:
        t.get_parser(lang).parse(b'')
    for name in ('cl100k_base','o200k_base','p50k_base','p50k_edit','r50k_base'):
        tiktoken.get_encoding(name).encode('offline test')
    from codewiki.cli.main import cli
    print('Portable smoke test OK')
else:
    from codewiki.cli.main import cli
    cli()
'@ | Set-Content "$root\launcher.py" -Encoding ASCII
@'
@echo off
setlocal
set "ROOT=%~dp0"
set "PATH=%ROOT%python;%ROOT%python\Scripts;%ROOT%nodejs;%ROOT%git\cmd;%PATH%"
set "PYTHONHOME="
set "PYTHONPATH="
set "GIT_PYTHON_GIT_EXECUTABLE=%ROOT%git\cmd\git.exe"
"%ROOT%python\python.exe" -I -X utf8 "%ROOT%launcher.py" %*
exit /b %ERRORLEVEL%
'@ | Set-Content "$root\codewiki.bat" -Encoding ASCII
@'
@echo off
call "%~dp0codewiki.bat" --portable-check
if errorlevel 1 exit /b %ERRORLEVEL%
call "%~dp0codewiki.bat" --version
if errorlevel 1 exit /b %ERRORLEVEL%
call "%~dp0codewiki.bat" generate --help
exit /b %ERRORLEVEL%
'@ | Set-Content "$root\check.bat" -Encoding ASCII
Run $py @('-I',"$root\launcher.py",'--portable-preload')
& $py -m pip freeze | Set-Content "$root\requirements-lock.txt"
& git -C $src rev-parse HEAD | Set-Content "$root\codewiki-commit.txt"
@'
Extract the entire archive. Run check.bat, then codewiki.bat config set --help.
Configure your approved internal model endpoint and run codewiki.bat generate --help.
Use codewiki.bat instead of Scripts\codewiki.exe. No credentials are bundled.
Smoke tests do not prove full offline operation; restrict egress and test a sample project.
'@ | Set-Content "$root\README.txt" -Encoding ASCII
$move="$env:RUNNER_TEMP\relocation test"
Move-Item $root $move
try { Run "$move\check.bat" @() } finally { Move-Item $move $root }
$zip=Join-Path $OutputDir ('CodeWiki-Offline-Windows-x64-'+(Get-Date -Format yyyyMMdd-HHmmss)+'.zip')
Run tar.exe @('-a','-cf',$zip,'-C',$env:RUNNER_TEMP,'CodeWiki-Offline-Windows-x64')
(Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()+'  '+[IO.Path]::GetFileName($zip) | Set-Content "$zip.sha256" -Encoding ASCII
