@echo off
setlocal
set "SOURCE=%~dp0remote-bridge"
set "TARGET=%USERPROFILE%\.config\opencode\skills\remote-bridge"
if not exist "%SOURCE%\SKILL.md" goto :missing_skill
if not exist "%SOURCE%\remote-bridge.exe" goto :missing_exe
if not exist "%SOURCE%\_internal\." goto :missing_internal
if not exist "%TARGET%" mkdir "%TARGET%"
if errorlevel 1 exit /b 1
robocopy "%SOURCE%" "%TARGET%" /E /R:2 /W:1 /NFL /NDL /NJH /NJS >nul
if errorlevel 8 goto :copy_failed
"%TARGET%\remote-bridge.exe" doctor
if errorlevel 1 exit /b 1
echo Installed OpenCode skill: %TARGET%
exit /b 0

:missing_skill
echo SKILL.md is missing from "%SOURCE%"
exit /b 1

:missing_exe
echo remote-bridge.exe is missing from "%SOURCE%"
exit /b 1

:missing_internal
echo The _internal directory is missing. Extract the complete onedir archive first.
exit /b 1

:copy_failed
echo Copy failed. Stop any previous bridge session and retry.
exit /b 1
