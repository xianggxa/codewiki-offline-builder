# Install remote-bridge in OpenCode (Windows)

The Windows onedir release is `remote-bridge-opencode-onedir.zip`. Extract the archive before installing. Inside `remote-bridge-opencode/remote-bridge/`, keep `remote-bridge.exe`, `_internal/` and `SKILL.md` together. The target Windows computer needs `ssh.exe`, SSH configuration and bastion access, but does not need Python or pywinpty installed.

## Global installation

Run `remote-bridge-opencode\install-global.cmd` from the extracted archive. It copies the complete skill directory to `%USERPROFILE%\.config\opencode\skills\remote-bridge` and runs `doctor` to check the bundled pywinpty. It does not log in to the bastion. Stop an already running old bridge before replacing installed files that may be locked.

## Project installation

Alternatively copy the entire extracted `remote-bridge` directory to `<project>\.opencode\skills\remote-bridge` and keep `_internal/` beside the EXE. If both project and global copies exist, update both to the same version.

In OpenCode, ask: “用 remote-bridge 查看 bastion.example.com 上的 pwd 和 ls”. If login is needed, run this in a human-operated Windows terminal:

```powershell
& "$env:USERPROFILE\.config\opencode\skills\remote-bridge\remote-bridge.exe" start bastion.example.com --keepalive 60
```

Enter Password and 2nd Password, wait for the remote shell prompt, then press `Ctrl+]`. The bridge continues in the background. Check it with `status bastion.example.com`; end it with `stop bastion.example.com` when finished. The EXE loads dependencies from its own `_internal` folder instead of extracting a new `_MEI` directory for each command.

On 1.8.7+, use `remote-bridge stop --all` to end all registered bridge sessions for the current Windows user, including named slots. The command prints a result for each session and exits with code 1 if any session could not be confirmed stopped.

Version 1.2.0 attempts to recover the same shell after a managed command or heartbeat times out. `status` reports `state=recovering` during recovery and `state=ready` on success. A timed-out command still exits with code 124 and is never retried automatically. Wait for recovery before requesting human `attach`; it is needed only when shell state cannot be confirmed (`needs_attach=true`) or when new authentication is required. To upgrade, stop the old session, install the new complete directory, and start a new session so the updated background process takes effect.

## Building the release on Windows

From the source archive, run `remote-bridge-python\build_windows.cmd` on the Windows machine whose Python environment runs the original script. The builder verifies the installed pywinpty version, runs the unit tests, builds onedir, checks `--help`, `--version` and `doctor`, then creates `remote-bridge-python\dist\remote-bridge-opencode-onedir.zip`. If the original script uses a particular Python, pass its `python.exe` path to the CMD script. Only the build machine needs Python and PyInstaller.
