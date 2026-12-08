"""POSIX PTY integration checks for remote shell wrappers (not bastion login)."""
import base64
import codecs
import os
from pathlib import Path
import shutil
import signal
import sys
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
                    self.assert_input_line_budget(s)

    def assert_input_line_budget(self, session):
        for write in session.proc.writes:
            for line in write.split('\r')[:-1]:
                self.assertLessEqual(len(line.encode()) + 1, ft.FRAGMENT_LINE_BYTES)
            self.assertNotIn('\n', write)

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

    def test_script_upload_retries_one_same_length_base64_corruption(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('bash')
            root = Path(directory)
            write = s.proc.write
            corrupted = []

            def corrupt_one_line(line):
                match = re.search(r'(?<=\r): ([A-Za-z0-9+/=]{80,})\r', line)
                if match and not corrupted:
                    index = match.start(1)
                    line = line[:index] + ('A' if line[index] != 'A' else 'B') + line[index + 1:]
                    corrupted.append(index)
                return write(line)

            s.proc.write = corrupt_one_line
            for size in (1, 288, 1200, 6144, 65536):
                with self.subTest(size=size):
                    src, dst = root / 'source.sh', root / 'remote.sh'
                    prefix = '#!/bin/sh\nprintf "%s\\n" \'中文 +/=\'\n# '.encode()
                    contents = b'x' if size == 1 else prefix + b'x' * (size - len(prefix) - 1) + b'\n'
                    src.write_bytes(contents)
                    with self.file_rpc(s, 'put_fast', remote=str(dst)) as (reader, send):
                        result = ft.upload_local(src, reader, send, False)
                    self.assertEqual(result['sha256'], hashlib.sha256(contents).hexdigest())
                    self.assertEqual(dst.read_bytes(), contents)
            self.assertEqual(len(corrupted), 1)
            self.assert_input_line_budget(s)

    def test_staging_checks_each_fragment_and_retries_without_duplicate_append(self):
        s = self.open_session('dash')
        write = s.proc.write
        exchange = s.packet_exchange
        stages = []
        dispatched = []
        missing_reply = False

        def corrupt_first_fragment(wire):
            self.assertEqual(wire.count('\r'), 1)
            if wire.startswith('_f '):
                parts = wire.split()
                stages.append(int(parts[1]))
                if len(stages) == 1:
                    parts[3] = ('A' if parts[3][0] != 'A' else 'B') + parts[3][1:]
                    write(' '.join(parts) + '\r')
                    return len(wire)
            elif 'eval ' in wire:
                dispatched.append(wire)
            return write(wire)

        def lose_one_ack(line, *args, **kwargs):
            nonlocal missing_reply
            match = exchange(line, *args, **kwargs)
            if line.startswith('_f 1 ') and not missing_reply:
                missing_reply = True
                raise TimeoutError('simulated lost acknowledgement after commit')
            return match

        s.proc.write = corrupt_first_fragment
        s.packet_exchange = lose_one_ack
        command = '# ' + 'comment ' * 100 + '\nprintf once'
        with self.assertLogs('remote_bridge', level='WARNING') as logs:
            self.assertEqual(s.execute(command, 5), (0, 'once'))
        self.assertEqual(stages[:5], [0, 0, 1, 1, 2])
        self.assertEqual(stages[4:], list(range(2, len(rb.packet_fragments(command.encode())))))
        self.assertEqual(len(dispatched), 1)
        self.assertTrue(any('packet_fragment_hash_mismatch index=0 attempt=1' in line for line in logs.output))
        self.assertTrue(any('packet_fragment_ack_missing index=1 attempt=1' in line for line in logs.output))
        self.assert_input_line_budget(s)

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

    def test_fast_transfer_preserves_binary_data_with_fewer_shell_round_trips(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('bash')
            root = Path(directory)
            source = root / 'source'
            restored = root / 'restored'
            payload = os.urandom(32768) + b'compressible text\r\n' * 2048
            source.write_bytes(payload)
            totals = {}
            s.stage_packet = mock.Mock(wraps=s.stage_packet)
            for mode, prefer_fast in (('standard', False), ('fast', True)):
                destination = root / mode
                before = len(s.proc.writes)
                with self.file_rpc(s, 'put', remote=str(destination), prefer_fast=prefer_fast) as (reader, send):
                    result = ft.upload_local(source, reader, send, False)
                self.assertEqual(destination.read_bytes(), payload)
                self.assertEqual(result['sha256'], hashlib.sha256(payload).hexdigest())
                sent = len(s.proc.writes) - before
                before = len(s.proc.writes)
                with self.file_rpc(s, 'get', remote=str(destination), prefer_fast=prefer_fast) as (reader, _):
                    ft.download_local(restored, reader)
                self.assertEqual(restored.read_bytes(), payload)
                totals[mode] = (sent, len(s.proc.writes) - before)
            self.assertLess(totals['fast'][0], totals['standard'][0])
            self.assertLess(totals['fast'][1], totals['standard'][1])
            receivers = [call.args[0] for call in s.stage_packet.call_args_list
                         if 'read -r tag off end n digest method extra' in call.args[0]]
            self.assertEqual(len(receivers), 1)
            self.assertEqual(s.last_file_operation['transport'], 'fast')
            self.assertFalse(s.last_file_operation['fallback'])
            self.assertEqual(s.execute('printf ok', 2), (0, 'ok'))

    def test_fast_upload_retries_dropped_data_and_reduces_window_only_if_needed(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            source, remote = Path(directory) / 'source', Path(directory) / 'target'
            payload = os.urandom(ft.FAST_UPLOAD_BLOCK + 1024)
            source.write_bytes(payload)
            write = s.proc.write
            for drops in (1, 2):
                with self.subTest(drops=drops):
                    remaining = drops
                    rejected = 0

                    def drop_data(wire):
                        nonlocal remaining, rejected
                        if remaining and wire.startswith(': 0 '):
                            # Report success to simulate a drop after the local PTY accepted the burst.
                            truncated, count = re.subn(r'(?<=\r): [A-Za-z0-9+/=]+\r', '', wire, count=1)
                            if count:
                                remaining -= 1
                                rejected += 1
                                write(truncated)
                                return len(wire)
                        return write(wire)

                    s.proc.write = drop_data
                    with self.assertLogs('remote_bridge', level='WARNING') as logs:
                        with self.file_rpc(s, 'put_fast', remote=str(remote),
                                           max_upload_block=ft.FAST_UPLOAD_BLOCK) as (reader, send):
                            result = ft.upload_local(source, reader, send, False)
                    self.assertEqual(rejected, drops)
                    self.assertTrue(any('upload_batch_retry offset=0' in event for event in logs.output))
                    self.assertEqual(s.last_file_operation['fallback'], drops == 2)
                    self.assertEqual(result['sha256'], hashlib.sha256(payload).hexdigest())
                    self.assertEqual(remote.read_bytes(), payload)
            self.assertEqual(s.execute('printf ok', 2), (0, 'ok'))

    def test_fast_upload_recovers_if_the_first_block_terminator_is_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            source, remote = Path(directory) / 'source', Path(directory) / 'target'
            payload = os.urandom(4096)
            source.write_bytes(payload)
            write = s.proc.write
            dropped = False

            def drop_tail(wire):
                nonlocal dropped
                if not dropped:
                    tail = re.search(r'(?:^|(?<=\r)): rb_[0-9a-f]{16}\r', wire)
                    if tail:
                        dropped = True
                        if tail.start():
                            write(wire[:tail.start()])
                        return len(wire)
                return write(wire)

            s.proc.write = drop_tail
            with self.file_rpc(s, 'put_fast', remote=str(remote), timeout=1) as (reader, send):
                ft.upload_local(source, reader, send, False)
            self.assertTrue(dropped)
            self.assertGreaterEqual(s.recovery_count, 1)
            self.assertFalse(s.last_file_operation['fallback'])
            self.assertTrue(s.ready)
            self.assertEqual(remote.read_bytes(), payload)

    def test_file_replies_ignore_stray_pty_prefix_in_both_transports(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            root = Path(directory)
            src, remote, local = root / 'source', root / 'remote', root / 'download'
            payload = os.urandom(10 * 1024)
            src.write_bytes(payload)
            execute = s._execute_locked

            def noisy_command(command, timeout, **options):
                if options.get('packed'):
                    command = "printf H;\n" + command
                return execute(command, timeout, **options)

            s._execute_locked = noisy_command
            for fast in (False, True):
                with self.subTest(fast=fast, operation='put'):
                    with self.file_rpc(s, 'put', remote=str(remote), prefer_fast=fast) as (reader, send):
                        result = ft.upload_local(src, reader, send, False)
                    self.assertEqual(result['sha256'], hashlib.sha256(payload).hexdigest())
                    self.assertEqual(remote.read_bytes(), payload)
                    if fast:
                        self.assertFalse(s.last_file_operation['fallback'])
                with self.subTest(fast=fast, operation='get'):
                    with self.file_rpc(s, 'get', remote=str(src), prefer_fast=fast) as (reader, _):
                        ft.download_local(local, reader)
                    self.assertEqual(local.read_bytes(), payload)
                    if fast:
                        self.assertFalse(s.last_file_operation['fallback'])
            self.assertEqual(s.execute('printf ok', 2), (0, 'ok'))

    def test_metadata_retries_damage_inside_frame_and_preserves_existing_target(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            remote, local = Path(directory) / 'remote', Path(directory) / 'download'
            remote.write_bytes(b'expected')
            execute = s._execute_locked
            mutations = []
            permanent = False

            def corrupt_metadata(command, timeout, **options):
                rc, output = execute(command, timeout, **options)
                if rc == 0 and 'm=$(md5sum' in command and (permanent or not mutations):
                    output, count = re.subn(r' ([0-9a-f]{64})>', r' H\1>', output)
                    mutations.append(count)
                return rc, output

            s._execute_locked = corrupt_metadata
            with self.file_rpc(s, 'get', remote=str(remote)) as (reader, _):
                ft.download_local(local, reader)
            self.assertEqual(local.read_bytes(), b'expected')
            self.assertEqual(mutations, [1])
            permanent = True
            local.write_bytes(b'original')
            with self.file_rpc(s, 'get', remote=str(remote)) as (reader, _):
                with self.assertRaisesRegex(ft.RemoteError, 'invalid remote file metadata'):
                    ft.download_local(local, reader)
            self.assertEqual(mutations, [1, 1, 1])
            self.assertEqual(local.read_bytes(), b'original')
            self.assertFalse(local.with_suffix('.part').exists())

    def test_short_remote_read_reports_expected_length_and_keeps_session_ready(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            remote, local = Path(directory) / 'remote', Path(directory) / 'download'
            remote.write_bytes(os.urandom(10 * 1024))
            local.write_bytes(b'original')
            execute = s._execute_locked
            s.trace_pty = True

            def shorten_read(command, timeout, **options):
                # The remote computes the correct checksum for the short payload.
                if 'skip="$block" count=1' in command:
                    command = command.replace('skip="$block" count=1', 'skip="$block" count=0')
                return execute(command, timeout, **options)

            s._execute_locked = shorten_read
            with self.assertLogs('remote_bridge', level='DEBUG') as trace:
                with self.file_rpc(s, 'get_fast', remote=str(remote)) as (reader, _):
                    with self.assertRaisesRegex(ft.RemoteError, 'expected 8192 bytes, decoded 0'):
                        ft.download_local(local, reader)
            self.assertTrue(any('pty_failure framing=download_block raw_hex=' in item for item in trace.output))
            self.assertTrue(any('rendered_repr=' in item for item in trace.output))
            self.assertEqual(local.read_bytes(), b'original')
            self.assertFalse(local.with_suffix('.part').exists())
            self.assertTrue(s.ready)
            self.assertEqual(s.execute('printf ok', 2), (0, 'ok'))

    def test_stalled_native_cleanup_write_returns_original_error_within_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            s = self.open_session('dash')
            remote = Path(directory) / 'target'
            remote.write_bytes(b'original')
            write = s.proc.write
            attempted, release = threading.Event(), threading.Event()
            cleanup_prefix = base64.b64encode(b'rm -f -- ').decode('ascii')

            def blocking_cleanup(wire):
                if wire.startswith('_f 0 ') and cleanup_prefix in wire:
                    attempted.set()
                    release.wait(5)
                    return len(wire)
                return write(wire)

            s.proc.write = blocking_cleanup
            entered = time.monotonic()
            try:
                with mock.patch.object(ft, 'CLEANUP_TIMEOUT', .25):
                    with self.file_rpc(s, 'put', remote=str(remote)) as (reader, send):
                        self.assertTrue(ft.read_frame(reader)['ready'])
                        send(ft.block_frame(9, b'invalid offset'))
                        with self.assertRaisesRegex(ft.RemoteError, 'transfer offset mismatch'):
                            ft.read_frame(reader)
                self.assertTrue(attempted.is_set())
                self.assertLess(time.monotonic() - entered, 2)
                self.assertTrue(s.write_stalled)
                self.assertFalse(s.ready)
                self.assertEqual(remote.read_bytes(), b'original')
                self.assertEqual(len(list(Path(directory).glob('*.part'))), 1)
            finally:
                release.set()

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
