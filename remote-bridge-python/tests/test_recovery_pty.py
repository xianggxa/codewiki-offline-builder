"""POSIX PTY integration checks for remote shell wrappers (not bastion login)."""
import codecs
import os
from pathlib import Path
import shutil
import signal
import sys
import subprocess
import threading
import time
import unittest
import tempfile
import shlex
import contextlib
import io
import socket
import hashlib
import re
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import remote_bridge as rb
import file_transfer as ft


class LocalPTY:
    def __init__(self, executable):
        import pty
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ['PS1'] = ''
            os.environ['PS2'] = ''
            if Path(executable).name == 'bash':
                os.execl(executable, executable, '--noprofile', '--norc', '-i')
            os.execl(executable, executable, '-i')
        self.exited = False
        self.writes = []
        self.decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        self.fileobj = self

    def write(self, text):
        self.writes.append(text)
        data = text.encode('utf-8')
        while data:
            data = data[os.write(self.fd, data):]

    def read(self, size):
        data = self.recv(size)
        if not data:
            raise EOFError
        return self.decoder.decode(data)

    def recv(self, size):
        return os.read(self.fd, size)

    def isalive(self):
        if self.exited:
            return False
        result, _ = os.waitpid(self.pid, os.WNOHANG)
        self.exited = bool(result)
        return not self.exited

    def terminate(self, force=True):
        # Terminate the local test foreground job as well as its parent shell.
        try:
            foreground = os.tcgetpgrp(self.fd)
            if foreground > 0 and foreground != os.getpgrp():
                os.killpg(foreground, signal.SIGKILL)
        except OSError:
            pass
        if not self.exited:
            try:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass
            self.exited = True


@unittest.skipUnless(os.name == 'posix', 'local POSIX PTY integration test')
class ShellRecoveryTests(unittest.TestCase):
    def test_same_host_slots_execute_concurrently_and_recover_independently(self):
        host = 'same-host'
        a, b = self.open_session('dash'), self.open_session('dash')
        b.read_only = True
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(rb, 'BASE_DIR', Path(directory)), \
                mock.patch.object(rb.SSHSession, 'start'):
            servers = []
            try:
                for slot, session in (('a', a), ('b', b)):
                    server = rb.BridgeServer(host, 'token-' + slot, 0, slot=slot)
                    server.session = session
                    thread = threading.Thread(target=server.run, daemon=True)
                    servers.append((server, thread))
                    thread.start()
                deadline = time.monotonic() + 3
                while not all(rb.read_state(host, slot) for slot in ('a', 'b')):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
                self.assertEqual(set(rb.list_sessions()), {(host, 'a'), (host, 'b')})
                self.assertIsNone(rb.ping(host))
                self.assertNotEqual(rb.log_path(host, 'a'), rb.log_path(host, 'b'))
                result_a = []
                slow = threading.Thread(target=lambda: result_a.append(
                    rb.request(host, 'exec', slot='a', command='sleep 30', timeout=3)), daemon=True)
                slow.start()
                deadline = time.monotonic() + 2
                while not a.begin_seen:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
                result_b = rb.request(host, 'exec', slot='b', command='echo other-slot', timeout=2)
                self.assertEqual((result_b['rc'], result_b['output']), (0, 'other-slot'))
                self.assertTrue(slow.is_alive(), 'slot b must complete before slot a')
                self.assertEqual(rb.ping(host, 'a')['state'], 'busy')
                self.assertTrue(rb.ping(host, 'b')['read_only'])
                slow.join(8)
                self.assertEqual(len(result_a), 1)
                self.assertEqual(result_a[0]['rc'], 124)
                self.assertTrue(result_a[0]['shell_recovered'])
                self.assertEqual(rb.ping(host, 'a')['recovery_count'], 1)
                self.assertEqual(rb.ping(host, 'b')['recovery_count'], 0)
                self.assertTrue(rb.request(host, 'stop', slot='a')['ok'])
                servers[0][1].join(3)
                self.assertIsNone(rb.read_state(host, 'a'))
                self.assertEqual(rb.ping(host, 'b')['slot'], 'b')
            finally:
                for server, thread in servers:
                    server.stop_event.set()
                    thread.join(3)

    @contextlib.contextmanager
    def file_rpc(self, session, op, **options):
        server = rb.BridgeServer.__new__(rb.BridgeServer)
        server.session, server.token = session, 'test-token'
        server.host, server.slot = session.host, None
        left, right = socket.socketpair()
        worker = threading.Thread(target=server.handle, args=(left,))
        worker.start()
        try:
            with right, tempfile.TemporaryDirectory() as local_state, \
                    mock.patch.object(rb, 'BASE_DIR', Path(local_state)):
                right.settimeout(15)
                options.setdefault('timeout', 4)
                rb.send_json(right, dict(token='test-token', op=op, **options))
                with right.makefile('rb') as reader:
                    yield reader, lambda frame: rb.send_json(right, frame)
        finally:
            worker.join(15)
            self.assertFalse(worker.is_alive())

    def open_pipe_session(self):
        bash = shutil.which('bash')
        if not bash:
            self.skipTest('bash is unavailable')
        proc = subprocess.Popen([bash, '--noprofile', '--norc'], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)

        class PipeTerminal:
            fileobj = None

            def write(self, line):
                proc.stdin.write(line.replace('\r', '\n').encode())
                proc.stdin.flush()

            def isalive(self):
                return proc.poll() is None

            def recv(self, count):
                return os.read(proc.stdout.fileno(), count)

            def terminate(self, force=True):
                proc.terminate()

        s = rb.SSHSession('bash-without-tty', 0)
        s.proc = PipeTerminal()
        s.proc.fileobj = s.proc
        s.running = s.raw_pty_reader = True
        thread = threading.Thread(target=s._reader_loop, daemon=True)
        thread.start()
        def stop():
            s.close()
            proc.wait(timeout=4)
            thread.join(4)
            proc.stdin.close()
            proc.stdout.close()

        self.addCleanup(stop)
        s.prepare()
        return s

    def test_argv_round_trip_and_long_script_exact_streams(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, {'HOME': directory}):
                s = self.open_session('dash')
            sentinel = Path(directory) / 'must-not-exist'
            values = ["a ' \" \\ ; $(touch {})".format(sentinel),
                      ("quoted ' 中文\n" * 280) + "end"]
            for value in values:
                with self.subTest(size=len(value)):
                    argv = ['sh', '-c', 'printf "%s\\n\\n" "$1"; printf "\\001err\\r\\n" >&2; exit 7',
                            'sh', value]
                    with self.file_rpc(s, 'exec_argv', argv=argv) as (reader, _):
                        out, err = io.BytesIO(), io.BytesIO()
                        result = ft.receive_data(reader, {'stdout': out, 'stderr': err})
                    self.assertEqual(result['rc'], 7)
                    self.assertEqual(out.getvalue(), value.encode() + b'\n\n')
                    self.assertEqual(err.getvalue(), b'\x01err\r\n')
                    self.assertFalse(sentinel.exists())
                    self.assertEqual(list((Path(directory) / '.remote_bridge_tmp').iterdir()), [])
                    stages = [w for w in s.proc.writes if w.startswith('_rbd=')]
                    self.assertTrue(stages)
                    self.assertTrue(all(len(w.encode()) <= ft.FRAGMENT_LINE_BYTES for w in stages))

    def test_long_script_timeout_cleans_staging_and_keeps_session(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, {'HOME': directory}):
                s = self.open_session('dash')
            command = '# ' + 'comment ' * 500 + '\nprintf prefix; printf warning >&2; sleep 30'
            with self.file_rpc(s, 'exec_script', command=command, timeout=1) as (reader, _):
                out, err = io.BytesIO(), io.BytesIO()
                result = ft.receive_data(reader, {'stdout': out, 'stderr': err})
            self.assertEqual(result['rc'], 124)
            self.assertTrue(result['partial'])
            self.assertEqual((out.getvalue(), err.getvalue()), (b'prefix', b'warning'))
            self.assertEqual(list((Path(directory) / '.remote_bridge_tmp').iterdir()), [])
            self.assertEqual(s.execute('printf still-ready', 2), (0, 'still-ready'))

    def test_gbk_keyword_and_plain_exec_timeout_output(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, {'HOME': directory}):
                s = self.open_session('dash')
            path = Path(directory) / 'gbk.log'
            expected = '这行有中文\n'.encode('gbk')
            path.write_bytes(b'other\n' + expected)
            with self.file_rpc(s, 'exec_argv', argv=['grep', '-aF', '--', '中文', str(path)],
                               encoding='gbk') as (reader, _):
                out, err = io.BytesIO(), io.BytesIO()
                result = ft.receive_data(reader, {'stdout': out, 'stderr': err})
            self.assertEqual((result['rc'], out.getvalue()), (0, expected))
            with self.assertRaises(rb.CommandFailure) as caught:
                s.execute("printf 'partial stdout'; sleep 30", 0.3)
            self.assertEqual((caught.exception.rc, caught.exception.output), (124, 'partial stdout'))

    def test_packed_command_uses_printf_and_dispatches_only_after_verified_stage(self):
        s = self.open_session('bash')
        write = s.proc.write
        corrupted = False
        command = "# drop-this-fragment " + 'a' * 240 + "\nprintf '%s' '引号 \" \\ ok'"
        def corrupt_first_attempt(line):
            nonlocal corrupted
            self.assertNotIn('base64 -d', line)
            self.assertNotIn('_f(){', line)
            self.assertEqual(line.count('\r'), 1)
            self.assertLessEqual(len(line.encode('ascii')), ft.FRAGMENT_LINE_BYTES)
            if 'drop-this-fragment' in line and not corrupted:
                corrupted = True
                line = line.replace('drop-this-fragment', 'DROP-this-fragment')
            return write(line)

        s.proc.write = corrupt_first_attempt
        with self.assertLogs('remote_bridge', level='INFO') as logs:
            self.assertEqual(s.execute(command, 5), (0, '引号 " \\ ok'))
        events = [line.split(':', 2)[-1].split()[0] for line in logs.output]
        self.assertTrue(corrupted)
        self.assertEqual(events.count('packet_hash_mismatch'), 1)
        self.assertEqual(events.count('command_write_started'), 1)
        self.assertLess(events.index('command_stage_verified'), events.index('command_write_started'))
        self.assertTrue(s.ready)

    def test_file_round_trip_backup_lf_and_pyc(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('bash')
            root = Path(directory)
            remote = root / "源 file ' +.py"
            remote.write_bytes(b'original')
            pyc = Path(str(remote) + 'c')
            pyc.touch()
            cache = root / '__pycache__'
            cache.mkdir()
            cached = cache / (remote.stem + '.cpython-39.pyc')
            cached.touch()
            unrelated = cache / 'other.cpython-39.pyc'
            unrelated.touch()
            src = root / 'input'
            data = (b'x' * (ft.BLOCK - 1) + b'\r\n' +
                    bytes(range(256)) * 10 + b'\x00\xff\r')
            src.write_bytes(data)
            with self.file_rpc(s, 'put', remote=str(remote), backup=True,
                               clear_pyc=True, mode='0640') as (reader, send):
                ft.upload_local(src, reader, send, True)
            expected = data.replace(b'\r\n', b'\n')
            self.assertEqual(remote.read_bytes(), expected)
            self.assertEqual(remote.stat().st_mode & 0o777, 0o640)
            self.assertEqual(Path(str(remote) + '.bak').read_bytes(), b'original')
            self.assertFalse(pyc.exists() or cached.exists())
            self.assertTrue(unrelated.exists())
            self.assertFalse(list(root.glob('*.new')) + list(root.glob('*.rb-*')))
            s.read_only = True
            local = root / 'output'
            local.write_bytes(b'local before')
            with self.file_rpc(s, 'get', remote=str(remote)) as (reader, _):
                ft.download_local(local, reader)
            self.assertEqual(local.read_bytes(), expected)
            with self.file_rpc(s, 'put', remote=str(remote)) as (reader, _):
                with self.assertRaisesRegex(ft.RemoteError, 'read-only') as error:
                    ft.read_frame(reader)
            self.assertEqual(error.exception.rc, 126)

    def test_upload_failures_clean_only_owned_temp_and_preserve_target(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            remote = Path(directory) / 'target'
            remote.write_bytes(b'original')
            part = Path(str(remote) + '.new')
            part.write_bytes(b'other upload')
            self.assertEqual(part.read_bytes(), b'other upload')
            part.unlink()
            for failure in ('offset', 'digest', 'disconnect'):
                with self.subTest(failure=failure):
                    with self.file_rpc(s, 'put', remote=str(remote), backup=True) as (reader, send):
                        self.assertTrue(ft.read_frame(reader)['ready'])
                        send(ft.block_frame(1 if failure == 'offset' else 0, b'abc'))
                        if failure != 'offset':
                            self.assertEqual(ft.read_frame(reader)['offset'], 3)
                        if failure == 'digest':
                            send(dict(done=True, size=3, md5='0' * 32))
                        if failure != 'disconnect':
                            with self.assertRaises(ft.RemoteError):
                                ft.read_frame(reader)
                    self.assertEqual(remote.read_bytes(), b'original')
                    self.assertFalse(part.exists())
                    self.assertEqual(list(Path(directory).iterdir()), [remote])
            self.assertEqual(s.execute('printf ok', 2), (0, 'ok'))

    def test_short_transfers_without_remote_tty_or_working_path_base64(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bad_base64 = root / 'base64'
            bad_base64.write_text('#!/bin/sh\nexit 9\n')
            bad_base64.chmod(0o755)
            with mock.patch.dict(os.environ, {'PATH': directory + os.pathsep + os.environ['PATH']}):
                s = self.open_pipe_session()
            self.assertEqual(s.pty_echo, 'no-tty')
            source, remote, restored = root / 'source', root / 'remote', root / 'restored'
            execute = s._execute_locked
            lines = []
            def verify_command(command, timeout, **options):
                self.assertFalse(options.get('packed') or options.get('input_lines'))
                self.assertFalse(ft.needs_script(command), command)
                lines.append(command)
                return execute(command, timeout, **options)

            s._execute_locked = verify_command
            with mock.patch.object(s, 'stage_packet', side_effect=AssertionError('unexpected staging')):
                for data, compressed in (('一行测试\r\n'.encode() * 10000, True), (os.urandom(3072), False),
                                         (b'', False)):
                    for transport in ('', '_fast'):
                        with self.subTest(size=len(data), transport=transport):
                            lines.clear()
                            source.write_bytes(data)
                            with self.file_rpc(s, 'put' + transport, remote=str(remote)) as (reader, send):
                                result = ft.upload_local(source, reader, send, False)
                            self.assertEqual(any('gzip -dc ' in c for c in lines), compressed)
                            self.assertEqual(result['sha256'], hashlib.sha256(data).hexdigest())
                            self.assertEqual(remote.read_bytes(), data)
                            with self.file_rpc(s, 'get' + transport, remote=str(remote)) as (reader, _):
                                ft.download_local(restored, reader)
                            self.assertEqual(restored.read_bytes(), data)
                            scratch = next(c.split()[-1].rstrip(')') for c in lines if 'mkdir -- /tmp/rb_' in c)
                            self.assertFalse(Path(scratch).exists())
                            self.assertFalse(list(root.glob('.rb-*.part')))
            self.assertTrue(s.ready)

    def test_upload_corruption_is_repaired_and_failed_repairs_leave_no_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('bash')
            root = Path(directory)
            source, remote = root / 'local', root / 'remote'
            source.write_bytes(b'content')
            remote.write_bytes(b'original')
            execute = s._execute_locked
            staging, patches = [], []
            permanent = False

            def corrupt(command, timeout, **options):
                if command.startswith("printf %s 'Y29udGVudA=='"):
                    if ' | dd ' in command:
                        patches.append(command)
                        if permanent:
                            command = command.replace('Y29u', 'Z29u', 1)
                    else:
                        staging.append(Path(command.split()[-1]).parent)
                        command = command.replace('Y29u', 'Z29u', 1)
                return execute(command, timeout, **options)

            s._execute_locked = corrupt
            with self.file_rpc(s, 'transfer', direction='put', remote=str(remote)) as (reader, send):
                result = ft.upload_local(source, reader, send, False)
            self.assertEqual(result['sha256'], hashlib.sha256(b'content').hexdigest())
            self.assertEqual(result['retries'], 1)
            self.assertEqual(len(patches), 1)
            self.assertEqual(remote.read_bytes(), b'content')

            permanent = True
            remote.write_bytes(b'original')
            with self.file_rpc(s, 'transfer', direction='put', remote=str(remote)) as (reader, send):
                with self.assertRaisesRegex(ft.RemoteError, 'upload repair at encoded byte 0'):
                    ft.upload_local(source, reader, send, False)
            self.assertEqual(len(staging), 2)
            self.assertEqual(len(patches), ft.UPLOAD_RETRIES + 2)
            self.assertTrue(all(not path.exists() for path in staging))
            self.assertFalse(list(root.glob('.rb-*.part')))
            self.assertEqual(remote.read_bytes(), b'original')
            self.assertTrue(s.ready)

    def test_upload_exit_72_rolls_back_the_current_append_and_shrinks(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_pipe_session()
            root = Path(directory)
            source, remote = root / 'source', root / 'remote'
            data = os.urandom(480)
            source.write_bytes(data)
            execute = s._execute_locked
            calls = []
            injected = False

            def fail_one_append(command, timeout, **options):
                nonlocal injected
                rc, output = execute(command, timeout, **options)
                if " >> /tmp/rb_" in command:
                    calls.append(len(shlex.split(command)[2]))
                    if not injected:
                        injected = True
                        return 72, output
                return rc, output

            s._execute_locked = fail_one_append
            with self.file_rpc(s, 'transfer', direction='put', remote=str(remote)) as (reader, send):
                result = ft.upload_local(source, reader, send, False)
            self.assertEqual(result['retries'], 1)
            self.assertEqual(remote.read_bytes(), data)
            self.assertEqual(calls[:2], [160, 80])
            self.assertTrue(s.ready)
            self.assertFalse(s.needs_attach)

    def test_download_invalid_or_changed_base64_preserves_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('bash')
            root = Path(directory)
            remote, local = root / 'remote', root / 'local'
            remote.write_bytes(b'abc')
            local.write_bytes(b'prior')
            execute = s._execute_locked
            for trial, expected in (('YQ==', 'length_expected'), ('YWJk', 'slice_sha256'),
                                    ('@!@', 'base64_decode')):
                with self.subTest(trial=trial):
                    attempts = []

                    def damage(command, timeout, **options):
                        rc, output = execute(command, timeout, **options)
                        if command.startswith('dd ') and command.endswith(' | /usr/bin/base64'):
                            attempts.append(command)
                            output = trial
                        return rc, output

                    s._execute_locked = damage
                    with self.file_rpc(s, 'transfer', direction='get', remote=str(remote),
                                       download_progress=True) as (reader, _):
                        with self.assertRaisesRegex(ft.RemoteError, expected):
                            ft.download_local(local, reader)
                    self.assertEqual(len(attempts), ft.DOWNLOAD_RETRIES + 1 + (trial == 'YWJk'))
                    self.assertEqual(local.read_bytes(), b'prior')
                    self.assertFalse(Path(str(local) + '.part').exists())
                    self.assertTrue(s.ready)
                    self.assertFalse(s.needs_attach)

    def test_large_download_converges_after_truncated_slices_without_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_pipe_session()
            root = Path(directory)
            remote, local = root / 'remote', root / 'local'
            execute = s._execute_locked
            windows = []
            fault_sizes = set()

            def truncate_tail(command, timeout, **options):
                self.assertFalse(ft.needs_script(command), command)
                rc, output = execute(command, timeout, **options)
                if command.startswith('dd ') and command.endswith(' | /usr/bin/base64'):
                    self.assertIn('2>/dev/null', command)
                    fields = command.split()
                    window = int(fields[1].split('=')[1])
                    offset = window * int(fields[2].split('=')[1])
                    windows.append((window, offset))
                    if window in fault_sizes:
                        fault_sizes.remove(window)
                        output = output.rstrip()[:-2]
                return rc, output

            s._execute_locked = truncate_tail
            with mock.patch.object(s, 'stage_packet', side_effect=AssertionError('unexpected staging')):
                for mib, faults in ((0.5, (32768, 16384)), (1, (65536,)), (4, ())):
                    with self.subTest(mib=mib):
                        size = int(mib * 1024 * 1024)
                        content = os.urandom(size)
                        remote.write_bytes(content)
                        windows.clear()
                        fault_sizes.update(faults)
                        with self.file_rpc(s, 'transfer', direction='get', remote=str(remote),
                                           download_progress=True) as (reader, _):
                            result = ft.download_local(local, reader)
                        self.assertEqual(result['sha256'], hashlib.sha256(content).hexdigest())
                        self.assertEqual(local.read_bytes(), content)
                        self.assertFalse(fault_sizes)
                        self.assertEqual(result['retries'], len(faults))
                        self.assertLessEqual(max(window for window, _ in windows), 64 * 1024)
                        if mib == 0.5:
                            self.assertEqual(windows[:4], [(32768, 0), (16384, 0), (8192, 0), (8192, 8192)])
                        elif mib == 1:
                            position = next(i for i, (window, _) in enumerate(windows) if window == 65536)
                            self.assertEqual(windows[position + 1], (32768, windows[position][1]))
                        self.assertTrue(s.ready)
                        self.assertFalse(s.needs_attach)

    def test_download_sha256_fallback_rereads_only_the_damaged_range(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_pipe_session()
            root = Path(directory)
            remote, local = root / 'remote', root / 'local'
            data = os.urandom(70001)
            remote.write_bytes(data)
            execute = s._execute_locked
            reads = []

            def corrupt(command, timeout, **options):
                rc, output = execute(command, timeout, **options)
                if command.startswith('dd ') and command.endswith(' | /usr/bin/base64'):
                    fields = command.split()
                    window = int(fields[1].split('=')[1])
                    offset = window * int(fields[2].split('=')[1])
                    reads.append((window, offset))
                    if (window, offset) == (32768, 32768):
                        output = ('A' if output[0] != 'A' else 'B') + output[1:]
                return rc, output

            s._execute_locked = corrupt
            with self.file_rpc(s, 'transfer', direction='get', remote=str(remote),
                               download_progress=True) as (reader, _):
                result = ft.download_local(local, reader)
            self.assertEqual(local.read_bytes(), data)
            self.assertEqual(result['retries'], 1)
            self.assertEqual(reads, [(32768, 0), (32768, 32768), (32768, 65536), (8192, 32768)])

    def test_cp_dispatches_both_directions_and_preserves_upload_options(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_pipe_session()
            root = Path(directory)
            source, remote, restored = root / 'source', root / 'remote', root / 'restored'
            source.write_bytes(b'first\r\nsecond\r\n')
            remote.write_bytes(b'old')

            def rpc(host, op, timeout, *, slot=None, **options):
                self.assertEqual((host, slot, op), ('bastion', 'git', 'transfer'))
                return self.file_rpc(s, op, timeout=timeout, **options)

            endpoint = 'bastion#git:' + str(remote)
            with mock.patch.object(rb, 'stream_request', rpc), mock.patch('sys.stdout', new_callable=io.StringIO):
                args = rb.parse_cli(['cp', '--backup', '--force-lf', '--mode', '0600', str(source), endpoint])
                self.assertEqual(rb.transfer_file(args), 0)
                args = rb.parse_cli(['cp', endpoint, str(restored)])
                self.assertEqual(rb.transfer_file(args), 0)
            self.assertEqual(restored.read_bytes(), b'first\nsecond\n')
            self.assertEqual(remote.stat().st_mode & 0o777, 0o600)
            self.assertEqual(Path(str(remote) + '.bak').read_bytes(), b'old')

    def test_multiline_exec_uses_terminal_even_when_file_download_is_unavailable(self):
        s = self.open_session('bash')
        with mock.patch.object(ft.RemoteFiles, 'download', side_effect=RuntimeError('broken file transport')):
            with self.file_rpc(s, 'exec', command="printf 'first\\n'\nprintf '第二行\\n'") as (reader, _):
                result = ft.read_frame(reader)
        self.assertEqual((result['rc'], result['output']), (0, 'first\n第二行'))
        self.assertIsNone(s.last_file_operation)
        self.assertTrue(s.ready)

    def test_file_operations_reject_legacy_before_sending_pty_input(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash', pty_reader='legacy')
            remote = Path(directory) / 'file'
            before = list(s.proc.writes)
            for op, options in (
                ('put', dict(remote=str(remote), prefer_fast=True)),
                ('put', dict(remote=str(remote))),
                ('get_fast', dict(remote=str(remote))),
                ('get', dict(remote=str(remote))),
                ('exec_script', dict(command='printf hello')),
            ):
                with self.subTest(op=op, options=options):
                    with self.file_rpc(s, op, **options) as (reader, _):
                        with self.assertRaisesRegex(ft.RemoteError, 'incremental_pty_reader=true'):
                            ft.read_frame(reader)
            self.assertEqual(s.proc.writes, before)
            self.assertEqual(list(Path(directory).iterdir()), [])
            self.assertEqual(s.execute('printf ok', 2), (0, 'ok'))

    def test_download_300k_and_record_terminal_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            root = Path(directory)
            source, target = root / 'source.bin', root / 'target.bin'
            payload = bytes(range(256)) * 1200
            source.write_bytes(payload)
            with self.file_rpc(s, 'get', remote=str(source)) as (reader, _):
                result = ft.download_local(target, reader)
            self.assertEqual(result['sha256'], hashlib.sha256(payload).hexdigest())
            self.assertEqual(target.read_bytes(), payload)
            self.assertEqual(s.last_file_operation['state'], 'succeeded')
            with self.file_rpc(s, 'get', remote=str(root / 'missing')) as (reader, _):
                with self.assertRaisesRegex(ft.RemoteError, r'remote file step failed \(exit 1\)'):
                    ft.download_local(target, reader)
            self.assertIsNone(s.file_operation)
            self.assertEqual(s.last_file_operation['state'], 'failed')
            self.assertEqual(s.last_file_operation['error_type'], 'RuntimeError')
            self.assertEqual(target.read_bytes(), payload)

    def test_argv_file_timeout_reaches_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, {'HOME': directory}):
                s = self.open_session('dash')
            argv_path = Path(directory) / 'args.json'
            argv = ['sh', '-c', 'printf "%s" "中文|a"; exit 7']
            argv_path.write_text(rb.json.dumps(argv, ensure_ascii=False), encoding='utf-8')
            args = rb.parse_cli(['exec', '--argv-file', str(argv_path), 'host', '-t', '50'])
            execute = s._execute_locked
            timeouts = []

            def capture_timeout(command, timeout, **options):
                if command.startswith('sh '):
                    timeouts.append((timeout, s.file_operation_timeout))
                return execute(command, timeout, **options)

            s._execute_locked = capture_timeout
            with self.file_rpc(s, 'exec_argv', timeout=args.timeout,
                               argv=rb.json.loads(args.argv_file.read_text(encoding='utf-8'))) as (reader, _):
                out = io.BytesIO()
                result = ft.receive_data(reader, {'stdout': out, 'stderr': io.BytesIO()})
            self.assertEqual(timeouts, [(50, 50)])
            self.assertEqual((result['rc'], out.getvalue()), (7, '中文|a'.encode()))
            self.assertEqual(s.last_file_operation['rc'], 7)

    def test_upload_reclaims_only_journaled_scratch(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            root = Path(directory)
            target = root / 'upload'
            old_nonce = '1' * 32
            journal = root / 'journal'
            journal.write_text(old_nonce + '\n', encoding='ascii')
            owned = root / ('upload.rb-' + old_nonce + '.part')
            foreign = root / ('upload.rb-' + '2' * 32 + '.part')
            legacy = root / 'upload.new'
            for path in (owned, foreign, legacy):
                path.write_bytes(b'scratch')
            files = ft.RemoteFiles(s._execute_locked, 4)
            data = b'new'
            reader = io.BytesIO()
            for frame in (ft.block_frame(0, data),
                          dict(done=True, size=len(data), md5=rb.hashlib.md5(data).hexdigest())):
                reader.write((rb.json.dumps(frame) + '\n').encode())
            reader.seek(0)
            with s.exec_lock:
                files.put(str(target), reader, lambda frame: None, '0644', False, False, journal)
            self.assertFalse(journal.exists() or owned.exists())
            self.assertEqual(foreign.read_bytes(), b'scratch')
            self.assertEqual(legacy.read_bytes(), b'scratch')
            self.assertEqual(target.read_bytes(), data)

    def test_download_bad_checksum_does_not_replace_local_file(self):
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory) / 'download'
            local.write_bytes(b'original')
            reader = io.BytesIO(b'{"offset":0,"data":"YWJj"}\n' +
                                b'{"done":true,"size":3,"md5":"' + b'0' * 32 + b'"}\n')
            with self.assertRaisesRegex(RuntimeError, 'MD5'):
                ft.download_local(local, reader)
            self.assertEqual(local.read_bytes(), b'original')
            self.assertFalse(Path(str(local) + '.part').exists())

    def test_cat_300_lines_and_missing_operand(self):
        s = self.open_session('bash')
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'example.log'
            p.write_text(''.join('第%d行 example\n' % i for i in range(300)), encoding='utf-8')
            for read_only in (False, True):
                with self.subTest(read_only=read_only):
                    s.read_only = read_only
                    rc, output = s.execute('cat -- ' + shlex.quote(str(p)), 3)
                    self.assertEqual(rc, 0)
                    self.assertEqual(len(output.splitlines()), 300)
                    self.assertTrue(s.begin_seen and s.end_seen)
                    self.assertEqual(s.execute('cat', 2), (0, ''))
                    self.assertTrue(s.ready)

    def test_read_only_queries_work_and_creation_is_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / 'example.log'
            existing.write_text('needle\nother\n')
            target = Path(directory) / 'new-file'
            s = self.open_session('bash')
            s.read_only = True
            command = 'grep -n needle ' + shlex.quote(str(existing)) + ' | head -n1'
            self.assertEqual(s.execute(command, 3), (0, '1:needle'))
            for operation in ('touch', 'mkdir', 'rm', 'mv'):
                with self.subTest(operation=operation):
                    with self.assertRaises(rb.PolicyDenied):
                        s.execute(operation + ' ' + shlex.quote(str(target)), 3)
            self.assertFalse(target.exists())
            self.assertEqual(s.execute('echo still-ready', 2), (0, 'still-ready'))

    def test_recursive_grep_across_three_directories_preserves_session(self):
        if not shutil.which('grep'):
            self.skipTest('grep unavailable')
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            line = 'needle ' + 'x' * 100 + '\n'
            for index in range(3):
                path = Path(directory) / ('dir' + str(index))
                path.mkdir()
                (path / 'example.log').write_text(line * 12000)
                paths.append(str(path))
            s = self.open_session('bash')
            command = 'grep -r -h -F -- needle ' + ' '.join(shlex.quote(p) for p in paths)
            rc, output = s.execute(command, 15)
            self.assertEqual(rc, 0)
            self.assertEqual(output.count('needle '), 36000)
            self.assertTrue(s.ready)
            self.assertEqual(s.execute("printf 'after-grep'", 2), (0, 'after-grep'))

    def open_session(self, shell, pty_reader='incremental'):
        executable = shutil.which(shell)
        if not executable:
            self.skipTest(shell + ' is unavailable')
        session = rb.SSHSession('local-shell-test', 0, pty_reader=pty_reader)
        session.proc = LocalPTY(executable)
        session.raw_pty_reader = pty_reader == 'incremental'
        session.running = True
        reader = threading.Thread(target=session._reader_loop, daemon=True)
        reader.start()
        def cleanup():
            session.close()
            reader.join(3)
            os.close(session.proc.fd)
        self.addCleanup(cleanup)
        session.prepare()
        return session

    def test_timeout_then_next_request_in_real_shells(self):
        for shell in ('bash', 'dash'):
            with self.subTest(shell=shell):
                s = self.open_session(shell)
                try:
                    with self.assertRaises(rb.CommandFailure) as error:
                        s.execute('sleep 30', 0.2)
                    self.assertEqual(error.exception.rc, 124)
                    self.assertTrue(error.exception.recovered)
                    self.assertTrue(s.ready)
                    self.assertEqual(s.execute("printf 'after-recovery\\n'", 2), (0, 'after-recovery'))
                    self.assertEqual(s.recovery_count, 1)
                finally:
                    self.doCleanups()

    def test_following_request_waits_for_recovery(self):
        s = self.open_session('bash')
        errors = []
        def first():
            try:
                s.execute('sleep 30', 0.3)
            except Exception as exc:
                errors.append(exc)
        worker = threading.Thread(target=first)
        worker.start()
        deadline = time.monotonic() + 2
        while not s.command_active and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(s.command_active)
        try:
            self.assertEqual(s.execute("printf 'queued-request\\n'", 3), (0, 'queued-request'))
        finally:
            worker.join(4)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], rb.CommandFailure)
        self.assertTrue(errors[0].recovered)

    def test_command_trap_changes_do_not_change_parent_shell(self):
        s = self.open_session('bash')
        self.assertEqual(s.execute("trap 'echo child-trap' INT; printf 'done'", 2), (0, 'done'))
        self.assertEqual(s.execute('trap -p INT', 2), (0, ''))

    def test_echo_enabled_by_command_is_restored_after_timeout(self):
        s = self.open_session('bash')
        with self.assertRaises(rb.CommandFailure) as error:
            s.execute('stty echo; sleep 30', 0.2)
        self.assertTrue(error.exception.recovered)
        self.assertEqual(s.execute("printf 'clean-result\\n'", 2), (0, 'clean-result'))

    def test_invalid_command_syntax_preserves_shell(self):
        s = self.open_session('bash')
        rc, _ = s.execute('if', 2)
        self.assertEqual(rc, 2)
        self.assertTrue(s.ready)
        self.assertEqual(s.execute("printf 'still-ready' # trailing comment", 2), (0, 'still-ready'))


if __name__ == '__main__':
    unittest.main()
