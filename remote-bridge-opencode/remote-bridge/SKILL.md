---
name: remote-bridge
description: Use the bundled Windows remote-bridge.exe in OpenCode to inspect an authenticated SSH bastion session, run authorized remote commands, or upload and download files through the unified remote-bridge cp command in 1.9.5+. Apply the remote change rules to uploads and other writes.
compatibility: opencode
---

# Remote bridge for Windows OpenCode

This directory contains the Python/pywinpty `remote-bridge.exe` and its `_internal` dependency directory. Keep the whole folder together. Resolve the executable **adjacent to this SKILL.md** to an absolute path before invoking it. Quote the path in the shell; in PowerShell use `& "<absolute-path>" ...`. Do not resolve `remote-bridge.exe` from `PATH`: an older Go binary may also exist.

## Working with a session

1. Identify the user's requested bridge host. If none is specified, use `bastion.example.com` only when the user is working with that known host; otherwise ask for the host alias.
2. Run `<bridge> status <host>` via the shell tool. Read `ready` and `ssh_alive` in its JSON output. `ready=true` and `ssh_alive=true` mean commands may be sent. `list` lists known sessions.
3. If `state=recovering`, wait briefly and recheck `status` (up to 15 seconds); do not attach or restart the bridge during recovery. `state=busy` means another request is running: wait for it rather than interrupting it. Only if disconnected or awaiting login, ask the human to run `<bridge> start <host> --keepalive 60` in their own interactive Windows terminal, complete Password and 2nd Password, wait for the remote shell prompt, and press `Ctrl+]`. OpenCode's noninteractive shell must not type, guess, log, or store passwords. Wait for the human to report completion, then recheck `status`.
4. Apply the remote change rules below before every `exec`. Execute the user's authorized remote command with `<bridge> exec <host> "<remote shell command>"`. Pass a single properly quoted command argument in the current local shell. For a longer command timeout, put `-t <seconds>` **before** the host: `<bridge> exec -t 120 <host> "<command>"`. The remote exit code is the bridge process exit code; report failures and stderr accurately.
5. The background bridge sends its own shell heartbeat after idle time. Do not run manual heartbeat commands in a loop. `status` reports `keepalive_count`, `last_keepalive`, and `keepalive_failures`.

## Parallel execution on one host (1.5.0+)

- Use distinct, already authenticated slots when the user wants independent commands to run in parallel. Run `<bridge> list` and check `<bridge> status --slot <slot> <host>` for each candidate. Check `--version` and the slot's daemon version for 1.5.0+. Omit `--slot` for the original default session.
- To set up another slot, have the user log in through `<bridge> start --slot <slot> <host>` in their Windows terminal, with `--read-only` whenever required for the task. Each slot starts its own SSH process and PTY. Follow the manual login and detach instructions above.
- Dispatch independent operations to distinct slots with `<bridge> exec --slot <slot> <host> "<command>"`. Put `--slot` before the host, including when combining it with `--argv` or `-t`. Use the same selector for `status`, `attach`, `logs`, and `stop`. For file copies, identify that session with `HOST#SLOT:/path`. Operations within one slot still serialize.
- Do not parallelize dependent commands or operations that target the same writable resource. Never switch slots to evade a policy rejection, and do not automatically retry a failed write on another slot. Check the same slot's status after a failure.
- When the user explicitly asks to stop all bridge sessions, run `<bridge> stop --all` with client version 1.8.7 or later. This stops the current Windows user's default and named sessions across hosts and interrupts active requests. Report any per-session failure. For a request limited to one host and slot, use `stop [--slot <slot>] <host>`.

## File transfers with cp (1.9.5+)

Use `<bridge> cp SRC DST` for uploads and downloads. Check `<bridge> --version` and `<bridge> status [--slot SLOT] HOST`. Require version 1.9.5 or later on both the client and running daemon, with `ready=true`, `ssh_alive=true`, and `incremental_pty_reader=true`. If the session needs an upgrade or restart, follow the login procedure and preserve its read-only setting.

| Task | Invocation |
| --- | --- |
| Upload one file | `<bridge> cp "D:/work/report.bin" "HOST:/tmp/report.bin"` |
| Download one file | `<bridge> cp "HOST:/tmp/report.bin" "D:/work/report-copy.bin"` |
| Download through a named slot | `<bridge> cp "HOST#SLOT:/tmp/report.bin" "D:/work/report-copy.bin"` |

- Quote each endpoint in the local shell. The position of the remote endpoint determines the direction. `SLOT:/path` also works when the slot identifies a single session. Use `HOST#SLOT:/path` when names are ambiguous.
- Let `cp` choose the transfer parameters and retry damaged ranges. Check the reported file size and SHA-256. Use `status.last_file_operation` and the selected slot's logs to diagnose failures.
- Apply the remote change rules before uploading. Upload options include `--mode 0644`, `--backup`, `--clear-pyc`, and `--force-lf`. A backup can replace `<remote>.bak`, cache cleanup deletes matching Python cache files, and LF conversion changes the uploaded bytes. Confirm authorization for each requested effect. Check the local destination before downloading and confirm authorization before replacing an existing local file.
- Inspect the destination and session state after an interrupted copy before retrying. Preserve existing temporary files whose ownership is unknown. Use `put` and `get` only for existing scripts that rely on those compatibility commands.

## Argument arrays (1.4.0+)

Check the client and daemon versions before using `<bridge> exec --argv <host> <json-array>`. Exact-output argument arrays and commands that require staging use the incremental PTY reader.

- Serialize argv as one JSON argument, using a JSON encoder when available. The first item names the executable; the remaining strings are literal arguments. Example JSON: `["grep","-F","--","a b","/srv/app.log"]`. Quote it for the **local** shell or pass it as one element of a process argument list. Use regular `exec` for shell syntax; treat an explicit `sh -c` in argv as a shell command when reviewing effects.
- On 1.6.0+, use `exec --argv <host> -` to pass UTF-8 JSON through stdin when local quoting is unreliable. For GBK logs, use `exec --argv --argv-encoding gbk <host> -` with `["grep","-aF","--","中文","/path/to/log"]`. Decode returned bytes using the log encoding.
- On 1.8.9+, regular `exec` returns combined terminal text, including when the command is long or multiline. For textual output with explicit argv or a script file, add `--terminal` before the host. The default `exec --argv` and `exec --raw-file` modes capture stdout and stderr separately as original bytes. These exact-output modes stage temporary files under `~/.remote_bridge_tmp/`, including for short argv commands. Use exact output only when the user-authorized operation permits those writes.

### Windows quoting

Use `<bridge> exec --argv-file <local-utf8-json> <host> -t 50` for literal arguments or `<bridge> exec --raw-file <local-utf8-script> <host> -t 50` for a shell script. Verify 1.6.1 or later on the live daemon and client for these options.

Set a user-supplied Git Bash path with `config --git-bash "<absolute Windows path to bash.exe>"` when authorized. New PTY sessions use that default. Check `git_bash` and `ssh_client` in `status`. When invoking the Windows executable from Git Bash, prefix the invocation with `MSYS2_ARG_CONV_EXCL='*'` and pass Windows local paths and original POSIX remote paths.

## Remote change rules

If `status` reports `read_only=true`, the daemon enforces a query allowlist. Read-only mode permits downloads through `cp` and allowlisted terminal `exec` commands. It rejects uploads and exact-output modes that write temporary remote files. Do not attempt remote file creation through touch, mkdir, cp, extraction, redirection, or scripts. A rejection exits with code 126 and leaves the session usable. Do not switch to another transport, use interactive attach, or stop/restart without the flag to evade a rejection. Only a user-requested mode change authorizes a new unrestricted session. In this mode, recovery failure requires a new human login via `stop` followed by `start --read-only`, rather than raw `attach`.

- Default to read-only commands. Status, listing, searching, and reading files may proceed without another confirmation. Check the *entire* command for side effects; a read-looking command can write through redirection, a pipe, `find -delete`, `-exec`, or a called script.
- Before creating, deleting, overwriting, editing, moving, or renaming remote files or directories, require the user's explicit authorization for the particular operation, host, and target path or narrowly defined set of paths. Authorization already given in the current conversation counts; do not request it again. A general request to inspect, troubleshoot, or run a task does not authorize unrelated file changes.
- Present the exact affected paths, intended change, and command before requesting missing authorization. Resolve ambiguous paths, wildcards, current directory, symlinks, and recursive scope through read-only inspection first. If the effect cannot be bounded or verified, do not run the command; ask the user to narrow the scope.
- Apply the same rule to indirect writes: shell redirection (`>`, `>>`), `tee`, `sed -i`, `touch`, `mkdir`, `cp`, `mv`, `rm`, `rsync`, archive extraction, package managers, Git operations, SQL writes, uploads, Python or shell scripts, and commands invoked through `sudo`, `sh -c`, pipelines, or nested SSH. Do not split a command into stages to evade this rule.
- Never infer deletion authority from a request to clean up, deploy, or fix a problem. For recursive removal, broad glob matches, and replacements of existing data, obtain authorization that explicitly covers those paths and effects. Do not execute unbounded deletion such as `rm -rf /`, `rm -rf ~`, or a dynamic path that could expand to them.
- After an authorized change, verify the result with read-only commands and report the affected paths and outcome. If a command fails or times out, inspect state before retrying a write; avoid duplicate creations or partially repeated changes.

Regular short `exec` returns plain text without terminal color/cursor escapes; `start` and `attach` preserve the interactive terminal. Commands run in a subshell. Do not use this tool for interactive prompts (sudo, editors, password changes). Use file transfers for binary files. Never put passwords, tokens, or other secrets in command arguments or logs. Do not call `stop` unless the user requests it.

After an `exec` timeout (exit code 124), inspect `status` first. On 1.6.0+, report any returned partial output and whether the session recovered. Shell recovery does not confirm that every remote child exited. The bridge attempts to recover the same shell automatically. If `ready=true`, continue with the next requested command; do not automatically repeat the failed command, especially a write whose effects may be partial. A timeout by itself does not require `attach`. Request human inspection with `<bridge> attach <host>` only if `state=manual_required` or `needs_attach=true`; after confirming a shell, the human can press `Ctrl+]` to prepare it again. For older bridges without the state fields, alive plus `ready=false` requires manual inspection. If SSH is dead, the human should run `start` again. To diagnose a failure, use `<bridge> logs <host>`; do not paste state JSON files because they contain local authentication tokens.
