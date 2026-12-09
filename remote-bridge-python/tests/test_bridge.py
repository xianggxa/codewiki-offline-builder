import codecs
from contextlib import ExitStack
import importlib.util
import io
from pathlib import Path
import queue
import socket
import re
import sys
import tempfile
import threading
import time
import unittest
import types
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import remote_bridge as rb


def command_markers(wrapped):
    token = re.search(r"'__REMOTE_BRIDGE_BEGIN_' '([a-f0-9]+)__'", wrapped).group(1)
    return '__REMOTE_BRIDGE_BEGIN_' + token + '__', '__REMOTE_BRIDGE_END_' + token + '_'


class FakePTY:
    def __init__(self):
        self.writes = []

    def isalive(self):
        return True

    def write(self, text):
        self.writes.append(text)


class BridgeTests(unittest.TestCase):
    def test_git_bash_uses_ssh_beside_the_selected_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            bash = Path(directory) / 'bash.exe'
            ssh = bash.with_name('ssh.exe')
            bash.touch()
            ssh.touch()
            args = rb.parse_cli(['start', '--git-bash', str(bash), 'host'])
            client = rb.git_ssh_client(args.git_bash)
            self.assertEqual(client, str(ssh.resolve()))
            command, _ = rb.daemon_command('host', 'token', 60, False, git_bash=bash)
            self.assertEqual(command[command.index('--git-bash') + 1], str(bash.resolve()))
            module = types.ModuleType('winpty')
            module.PtyProcess = mock.Mock()
            with mock.patch.dict(sys.modules, {'winpty': module}):
                rb.SSHSession('host', pty_reader='legacy', git_bash=bash)._start_winpty()
            launch = module.PtyProcess.spawn.call_args.args[0]
            self.assertEqual(launch[:7], [str(bash), '--noprofile', '--norc', '-c', 'exec "$@"',
                                         'remote-bridge', ssh.resolve().as_posix()])
            self.assertEqual(launch[-2:], ['--', 'host'])

    def test_new_slots_inherit_default_with_optional_session_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git, other = root / 'Git', root / 'Other Git'
            for path in (git, other):
                path.mkdir()
                (path / 'bash.exe').touch()
                (path / 'ssh.exe').touch()
            bash = git / 'bash.exe'
            override = other / 'bash.exe'
            with mock.patch.object(rb, 'BASE_DIR', root / 'data'), \
                    mock.patch('sys.stdout', new_callable=io.StringIO), \
                    mock.patch.object(rb.subprocess, 'DETACHED_PROCESS', 8, create=True), \
                    mock.patch.object(rb.subprocess, 'CREATE_NEW_PROCESS_GROUP', 512, create=True), \
                    mock.patch.object(rb.subprocess, 'Popen') as popen, \
                    mock.patch.object(rb, 'attach_and_prepare', return_value=0):
                rb.configure_defaults(rb.parse_cli(['config', '--git-bash', str(bash)]))
                self.assertEqual(rb.read_git_bash_default(), str(bash.resolve()))
                self.assertEqual(list(rb.list_sessions()), [])
                for options, expected in (
                    ([], bash),
                    (['--git-bash', str(override)], override),
                    (['--pty-reader', 'incremental'], bash),
                ):
                    args = rb.parse_cli(['start', '--slot', 'git', 'host', *options])
                    with mock.patch.object(rb, 'ping', side_effect=[None, {'ok': True}]), \
                            mock.patch.object(rb, 'read_state', return_value={'token': 'test-token'}), \
                            mock.patch.object(rb.secrets, 'token_hex', return_value='test-token'):
                        self.assertEqual(rb.start_bridge(args), 0)
                    command = popen.call_args.args[0]
                    self.assertEqual(command[command.index('--git-bash') + 1], str(expected.resolve()))
                self.assertEqual(rb.read_git_bash_default(), str(bash.resolve()))
                with self.assertRaisesRegex(ValueError, 'must point'):
                    rb.configure_defaults(rb.parse_cli(['config', '--git-bash', str(root / 'missing.exe')]))
                self.assertEqual(rb.read_git_bash_default(), str(bash.resolve()))
                rb.configure_defaults(rb.parse_cli(['config', '--clear-git-bash']))
                self.assertIsNone(rb.read_git_bash_default())

    def test_legacy_reader_does_not_patch_pywinpty(self):
        module = types.ModuleType('winpty')
        module.PtyProcess = mock.Mock()
        with mock.patch.dict(sys.modules, {'winpty': module}), \
                mock.patch.object(rb, 'configure_pty_forwarder') as configure, \
                mock.patch.object(rb.threading, 'Thread'):
            s = rb.SSHSession('test-host', pty_reader='legacy')
            s.start()
        configure.assert_not_called()
        self.assertFalse(s.raw_pty_reader)
        self.assertEqual(s.pty_reader, 'legacy')

    def test_incremental_reader_is_default_and_checks_the_socket(self):
        module = types.ModuleType('winpty')
        module.PtyProcess = mock.Mock()
        left, right = socket.socketpair()
        module.PtyProcess.spawn.return_value.fileobj = left
        with left, right, mock.patch.dict(sys.modules, {'winpty': module}), \
                mock.patch.object(rb, 'configure_pty_forwarder', return_value=True) as configure, \
                mock.patch.object(rb.threading, 'Thread'):
            s = rb.SSHSession('test-host')
            s.start()
        configure.assert_called_once_with(module.PtyProcess)
        self.assertTrue(s.raw_pty_reader)
        args = rb.parse_cli(['start', 'host'])
        self.assertEqual(args.pty_reader, 'incremental')
        command, _ = rb.daemon_command('host', 'token', 60, False)
        self.assertEqual(command[command.index('--pty-reader') + 1], 'incremental')

    def test_incremental_start_surfaces_unsupported_pywinpty(self):
        module = types.ModuleType('winpty')
        module.PtyProcess = mock.Mock()
        with mock.patch.dict(sys.modules, {'winpty': module}), \
                mock.patch.object(rb, 'configure_pty_forwarder', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'incremental PTY reader is unavailable'):
                rb.SSHSession('test-host').start()
            module.PtyProcess.spawn.assert_not_called()

    def test_legacy_reader_uses_public_read_even_when_socket_exists(self):
        s = self.session()
        s.pty_reader = 'legacy'
        s.proc.fileobj = mock.Mock()
        s.proc.read = mock.Mock(side_effect=['example output\r\n', EOFError()])
        s.capture_start(streaming=True)
        s._reader_loop()
        self.assertEqual(''.join(s.capture_chunks), 'example output\r\n')
        self.assertEqual(s.proc.read.call_args_list, [mock.call(4096), mock.call(4096)])
        s.proc.fileobj.recv.assert_not_called()

    def test_markers_interleaved_with_terminal_controls_do_not_hang(self):
        s = self.session()
        def write(wrapped):
            begin, end = command_markers(wrapped)
            decorate = lambda value: '\x1b[0m'.join(value[i:i + 7] for i in range(0, len(value), 7))
            data = decorate(begin) + '\r\n' + 'example line\r\n' * 300 + decorate(end + '0__')
            self.assertNotIn(begin, data)
            self.assertNotIn(end, data)
            with s.capture_lock:
                # Deliberately split CSI sequences between transport reads.
                s.capture_chunks.extend(data[i:i + 3] for i in range(0, len(data), 3))
                s.capture_lock.notify_all()
        s.proc.write = write
        self.assertEqual(s.execute('cat example.log', 2), (0, ('example line\n' * 300).rstrip()))
        self.assertTrue(s.begin_seen)
        self.assertTrue(s.end_seen)
        self.assertEqual(s.recovery_count, 0)
        self.assertTrue(s.ready)

    def test_recovery_marker_also_tolerates_terminal_controls(self):
        s = self.session()
        s.capture_start(streaming=True)
        s._recovery_filter = rb.TerminalControlFilter()
        s.capture_chunks.extend(['__END_abc_', '\x1b[', '0m130__'])
        self.assertTrue(s._wait_for_recovery_marker(re.compile('__END_abc_130__'), 1))

    def test_forwarder_preserves_a_large_multibyte_payload(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        payload = ('匹配行\n' * 200000).encode('utf-8')
        backend = mock.Mock()
        backend.read.return_value = payload.decode('utf-8')
        backend.iseof.return_value = True
        with server:
            server.bind(('127.0.0.1', 0))
            server.listen(1)
            server.settimeout(3)
            worker = threading.Thread(target=rb._forward_pty_output,
                                      args=(server.getsockname(), backend, True))
            worker.start()
            conn, _ = server.accept()
            result = bytearray()
            with conn:
                conn.settimeout(3)
                while True:
                    chunk = conn.recv(8192)
                    if not chunk:
                        break
                    result.extend(chunk)
            worker.join(3)
            self.assertFalse(worker.is_alive())
        self.assertEqual(bytes(result), payload)

    def test_forwarder_patch_requires_known_contract(self):
        module = types.ModuleType('winpty.ptyprocess')
        module._read_in_thread = lambda address, pty, blocking: None
        cls = type('PtyProcess', (), {'__module__': module.__name__})
        with mock.patch.dict(sys.modules, {module.__name__: module}):
            self.assertTrue(rb.configure_pty_forwarder(cls))
            self.assertIs(module._read_in_thread, rb._forward_pty_output)
            self.assertTrue(rb.configure_pty_forwarder(cls))
            module._read_in_thread = lambda different_contract: None
            self.assertFalse(rb.configure_pty_forwarder(cls))

    def test_pty_benchmark_verifies_complete_records_without_waiting_for_eof(self):
        for lost_record in (False, True):
            with self.subTest(lost_record=lost_record):
                pty_class = mock.Mock()

                def spawn(command, cwd, dimensions):
                    self.assertEqual(command[1:], ['/d', '/c', 'type', 'probe.txt'])
                    records = (Path(cwd) / 'probe.txt').read_bytes().splitlines(keepends=True)
                    if lost_record:
                        del records[123]
                    data = b'\x1b[?25h' + b''.join(records)
                    chunks = [data[i:i + 65534] for i in range(0, len(data), 65534)]
                    # Split the final marker across socket reads.
                    chunks[-1:] = [chunks[-1][:-15], chunks[-1][-15:]]
                    proc = mock.Mock()
                    proc.fileobj.__enter__ = mock.Mock(return_value=mock.Mock())
                    proc.fileobj.__exit__ = mock.Mock()
                    proc.fileobj.__enter__.return_value.recv.side_effect = chunks
                    return proc

                pty_class.spawn.side_effect = spawn
                if lost_record:
                    with self.assertRaisesRegex(RuntimeError, 'integrity check failed'):
                        rb.benchmark_pty(pty_class)
                else:
                    with mock.patch('sys.stdout', new_callable=io.StringIO) as output:
                        rb.benchmark_pty(pty_class)
                    self.assertIn('2097152 payload bytes', output.getvalue())

    def test_raw_pty_reader_tolerates_split_and_invalid_utf8(self):
        s = self.session()
        left, right = socket.socketpair()
        s.proc.fileobj = left
        s.raw_pty_reader = True
        s.capture_start(streaming=True)
        worker = threading.Thread(target=s._reader_loop)
        with left, right:
            worker.start()
            for byte in '中文'.encode('utf-8'):
                right.sendall(bytes([byte]))
            right.sendall(b'\xffafter')
            right.shutdown(socket.SHUT_WR)
            worker.join(3)
            self.assertFalse(worker.is_alive())
        self.assertEqual(''.join(s.capture_chunks), '中文\ufffdafter')
        self.assertIsNone(s.reader_error)

    def test_plain_command_result_strips_ls_terminal_controls(self):
        raw = ('\x1b[?25h\x1b[?25l\x1b[1m\x1b[94mafa3\x1b[m  '
               '\x1b[1m\x1b[94mappdata\x1b[m\x1b[13X\r\n'
               '\x1b]0;window title\x07中文名\x1b[0m\r\n')
        self.assertEqual(rb.plain_command_output(raw), 'afa3  appdata\n中文名\n')

    def test_plain_command_result_handles_string_terminator_and_split_control(self):
        raw = '\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\n'
        self.assertEqual(rb.plain_command_output(raw), 'link\n')

    def session(self):
        obj = rb.SSHSession('test-host', 60)
        obj.proc = FakePTY()
        obj.running = True
        obj.ready = True
        obj.last_activity = time.monotonic() - 120
        return obj

    def test_keepalive_idle_success(self):
        s = self.session()
        with mock.patch.object(s, '_execute_locked', return_value=(0, '')) as execute:
            self.assertTrue(s.keepalive_once())
            execute.assert_called_once_with(':', 10)
        self.assertEqual(s.keepalive_count, 1)
        self.assertIsNotNone(s.last_keepalive)

    def test_keepalive_skips_authentication(self):
        s = self.session()
        s.ready = False
        with mock.patch.object(s, '_execute_locked') as execute:
            self.assertFalse(s.keepalive_once())
            execute.assert_not_called()

    def test_keepalive_skips_attached_console(self):
        s = self.session()
        s.attach_socket = object()
        with mock.patch.object(s, '_execute_locked') as execute:
            self.assertFalse(s.keepalive_once())
            execute.assert_not_called()

    def test_keepalive_skips_busy_command(self):
        s = self.session()
        s.exec_lock.acquire()
        try:
            self.assertFalse(s.keepalive_once())
        finally:
            s.exec_lock.release()

    def test_keepalive_skips_recent_activity_and_disabled(self):
        s = self.session()
        s.last_activity = time.monotonic()
        self.assertFalse(s.keepalive_once())
        s.last_activity -= 120
        s.keepalive = 0
        self.assertFalse(s.keepalive_once())

    def test_keepalive_failure_pauses_further_commands(self):
        s = self.session()
        with mock.patch.object(s, '_execute_locked', side_effect=TimeoutError) as execute:
            self.assertFalse(s.keepalive_once())
            self.assertFalse(s.keepalive_once())
            execute.assert_called_once()
        self.assertFalse(s.ready)
        self.assertEqual(s.keepalive_failures, 1)

    def test_keepalive_rechecks_readiness_under_lock(self):
        s = self.session()
        lock = mock.Mock()
        def acquire(blocking):
            s.ready = False
            return True
        lock.acquire.side_effect = acquire
        s.exec_lock = lock
        with mock.patch.object(s, '_execute_locked') as execute:
            self.assertFalse(s.keepalive_once())
            execute.assert_not_called()
        lock.release.assert_called_once()

    def test_timeout_invalidates_ready_and_interrupts_user_command(self):
        s = self.session()
        with mock.patch.object(s, 'wait_for_command', side_effect=TimeoutError), \
                mock.patch.object(s, '_wait_for_recovery_marker', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'timed out'):
                s.execute('sleep 99', 1)
        self.assertFalse(s.ready)
        self.assertTrue(s.needs_attach)
        self.assertEqual(s.proc.writes[-1], '\x03')
        self.assertFalse(any('stty sane' in value for value in s.proc.writes))

    def test_late_completion_recovers_without_interrupting_or_repeating_command(self):
        s = self.session()
        with mock.patch.object(s, 'wait_for_command', side_effect=TimeoutError), \
                mock.patch.object(s, '_wait_for_recovery_marker', side_effect=[True, True]):
            with self.assertRaises(rb.CommandFailure) as error:
                s.execute('echo run-once', 1)
        self.assertEqual(error.exception.rc, 124)
        self.assertTrue(error.exception.recovered)
        self.assertTrue(s.ready)
        self.assertFalse(s.needs_attach)
        self.assertEqual(s.recovery_count, 1)
        self.assertNotIn('\x03', s.proc.writes)
        self.assertEqual(sum('echo run-once' in value for value in s.proc.writes), 1)

    def test_keepalive_can_continue_after_successful_recovery(self):
        s = self.session()
        with mock.patch.object(s, '_execute_locked', side_effect=rb.CommandFailure(
                'timeout; recovered', rc=124, recovered=True)):
            self.assertFalse(s.keepalive_once())
        self.assertTrue(s.ready)
        self.assertEqual(s.keepalive_failures, 1)
        with mock.patch.object(s, '_execute_locked', return_value=(0, '')):
            self.assertTrue(s.keepalive_once())

    def test_recovery_status_and_timeout_response(self):
        s = self.session()
        server = rb.BridgeServer.__new__(rb.BridgeServer)
        server.host, server.token, server.session = 'test-host', 'unit-test-token', s
        server.slot = None
        s.recovering = True
        self.assertEqual(server.snapshot()['state'], 'recovering')
        s.recovering = False
        left, right = socket.socketpair()
        with left, right, mock.patch.object(s, 'execute', side_effect=rb.CommandFailure(
                'timeout; shell recovered', rc=124, recovered=True)):
            right.settimeout(2)
            worker = threading.Thread(target=server.handle, args=(left,))
            worker.start()
            rb.send_json(right, dict(token=server.token, op='exec', command='sleep 30', timeout=1))
            result = rb.json.loads(rb.recv_line(right))
            worker.join(2)
            self.assertFalse(worker.is_alive())
        self.assertEqual(result['rc'], 124)
        self.assertTrue(result['shell_recovered'])
        self.assertFalse(result['needs_attach'])

    def test_failed_dispatch_never_injects_recovery_into_unknown_program(self):
        s = self.session()
        with mock.patch.object(s, 'write', side_effect=OSError('write failed')), \
                mock.patch.object(s, '_recover_locked') as recover:
            with self.assertRaises(rb.CommandFailure):
                s.execute('echo once', 1)
            recover.assert_not_called()

    def test_echoed_wrapper_cannot_forge_markers(self):
        s = self.session()
        def fail(begin, end, timeout):
            self.assertNotIn(begin, s.proc.writes[-1])
            self.assertNotIn(end, s.proc.writes[-1])
            raise TimeoutError
        with mock.patch.object(s, 'wait_for_command', side_effect=fail), \
                mock.patch.object(s, '_wait_for_recovery_marker', return_value=False):
            with self.assertRaises(rb.CommandFailure):
                s.execute('echo hello', 1)

    def test_prepare_marker_not_present_in_input(self):
        s = self.session()
        def wait(check, timeout):
            command = s.proc.writes[-1]
            self.assertIsNone(check(command))
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 8)
            return check('@abc{\r\nspeed 38400; -echo -echonl;\r\n@abc}')
        with mock.patch.object(rb.secrets, 'token_hex', return_value='abc'), \
                mock.patch.object(s, 'wait_for', side_effect=wait):
            s.prepare()
        self.assertTrue(s.ready)
        self.assertEqual(s.pty_echo, 'off')
        self.assertTrue(s.proc.writes[0].startswith('if test -t 0;then stty -echo -echonl;'))

    def test_managed_write_resends_only_the_unwritten_tail_and_traces_prefix(self):
        s = self.session()
        self.addCleanup(s.close)
        s.ever_prepared = s.trace_pty = True
        accepted = []

        def short_write(value):
            accepted.append(value[:3])
            return len(accepted[-1])

        s.proc.write = short_write
        with self.assertLogs('remote_bridge', level='DEBUG') as logs:
            s.write_data([': abc', ': def'], 4096, time.monotonic() + 1)
        self.assertEqual(''.join(accepted), ': abc\r: def\r')
        self.assertTrue(any('hex=3a 20 61' in event for event in logs.output))
        self.assertTrue(any('data_write offset=4096' in event and 'accepted=12' in event
                            for event in logs.output))

    def test_frozen_daemon_has_independent_environment(self):
        with mock.patch.object(sys, 'frozen', True, create=True):
            command, env = rb.daemon_command('host', 'token', 60, True)
        self.assertEqual(command[:4], [sys.executable, '_serve', 'host', 'token'])
        self.assertEqual(env['PYINSTALLER_RESET_ENVIRONMENT'], '1')
        self.assertIn('--debug', command)

    def test_script_daemon_includes_script_path(self):
        with mock.patch.object(sys, 'frozen', False, create=True):
            command, _ = rb.daemon_command('host', 'token', 60, False)
        self.assertTrue(command[1].endswith('remote_bridge.py'))
        self.assertEqual(command[2], '_serve')

    def test_json_and_following_utf8_are_not_overread(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b'OK\n' + '中文'.encode('utf-8'))
            self.assertEqual(rb.recv_line(right), 'OK')
            self.assertEqual(right.recv(6).decode('utf-8'), '中文')

    def test_attach_replays_prompt_and_preserves_enter(self):
        s = self.session()
        s.ready = False
        s.pending.extend(b'Password:')
        left, right = socket.socketpair()
        with left, right:
            right.settimeout(2)
            thread = threading.Thread(target=s.attach, args=(left,))
            thread.start()
            self.assertEqual(rb.recv_line(right), 'OK')
            self.assertEqual(right.recv(9), b'Password:')
            # This is dummy test input, never a user credential.
            for ch in '测试\r'.encode('utf-8'):
                right.sendall(bytes([ch]))
            right.shutdown(socket.SHUT_WR)
            thread.join(2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(''.join(s.proc.writes), '测试\r')
        self.assertIsNone(s.attach_socket)
        self.assertFalse(s.exec_lock.locked())

    def test_request_timeout_is_not_connection_timeout(self):
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        with mock.patch.object(rb, 'read_state', return_value=dict(port=1, token='test')), \
                mock.patch.object(rb.socket, 'create_connection', return_value=connection), \
                mock.patch.object(rb, 'recv_line', return_value='{"ok":true}'):
            rb.request('host', 'exec', command='true', timeout=600)
            connection.settimeout.assert_called_with(720)
            rb.request('host', 'exec', command='true', timeout=0)
            connection.settimeout.assert_called_with(None)
            rb.request('host', 'prepare')
            connection.settimeout.assert_called_with(15)

    def test_cli_options(self):
        args = rb.build_parser().parse_args(['start', 'host', '--keepalive', '30', '--debug'])
        self.assertEqual(args.keepalive, 30)
        self.assertTrue(args.debug)
        args = rb.build_parser().parse_args(['exec', '-t', '120', 'host', 'echo hi'])
        self.assertEqual(args.timeout, 120)
        self.assertEqual(args.command, ['echo hi'])

    def test_copy_endpoint_distinguishes_windows_paths_and_named_sessions(self):
        for local in (r'C:\work\a.bin', 'd:/work/a.bin', 'E:relative.bin', r'\\share\dir\a.bin'):
            self.assertIsNone(rb.copy_endpoint(local))
        self.assertEqual(rb.copy_endpoint('bastion:/var/data/file'), ('bastion', None, '/var/data/file'))
        self.assertEqual(rb.copy_endpoint('bastion#git:~/file'), ('bastion', 'git', '~/file'))
        self.assertEqual(rb.copy_endpoint('[2001:db8::1]:/var/data'), ('2001:db8::1', None, '/var/data'))
        sessions = [('host-a', None), ('host-a', 'git'), ('host-b', 'lab'), ('host-c', 'git')]
        with mock.patch.object(rb, 'list_sessions', return_value=iter(sessions)):
            self.assertEqual(rb.copy_session('host-a', None), ('host-a', None))
        with mock.patch.object(rb, 'list_sessions', return_value=iter(sessions)):
            self.assertEqual(rb.copy_session('lab', None), ('host-b', 'lab'))
        with mock.patch.object(rb, 'list_sessions', return_value=iter(sessions)):
            self.assertEqual(rb.copy_session('host-b', None), ('host-b', 'lab'))
        with mock.patch.object(rb, 'list_sessions', return_value=iter(sessions)):
            with self.assertRaisesRegex(ValueError, 'multiple sessions'):
                rb.copy_session('git', None)
        self.assertEqual(rb.copy_session('host-c', 'git'), ('host-c', 'git'))
        with self.assertRaisesRegex(ValueError, 'one local path'):
            rb.transfer_file(rb.parse_cli(['cp', 'C:/source', 'D:/target']))
        with self.assertRaisesRegex(ValueError, 'one local path'):
            rb.transfer_file(rb.parse_cli(['cp', 'one:/source', 'two:/target']))
        with self.assertRaisesRegex(ValueError, 'only to uploads'):
            rb.transfer_file(rb.parse_cli(['cp', '--mode', '0644', 'host:/source', 'D:/target']))

    def test_stop_all_cli_requires_an_exclusive_target(self):
        args = rb.parse_cli(['stop', '--all'])
        self.assertTrue(args.all_sessions)
        self.assertIsNone(args.host)
        args = rb.parse_cli(['stop', '--slot', 'git', 'host'])
        self.assertEqual((args.all_sessions, args.host, args.slot), (False, 'host', 'git'))
        with mock.patch('sys.stderr', new_callable=io.StringIO):
            for operands in ([], ['--all', 'host'], ['--all', '--slot', 'git']):
                with self.subTest(operands=operands), self.assertRaises(SystemExit) as exit:
                    rb.parse_cli(['stop', *operands])
                self.assertEqual(exit.exception.code, 2)

    def test_remove_owned_state_retries_after_windows_sharing_violation(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(rb, 'BASE_DIR', Path(directory)):
            rb.save_state('host', {'token': 'owner'})
            path = rb.state_path('host')
            unlink = type(path).unlink
            busy = PermissionError('file is in use')
            busy.winerror = 32
            attempts = []

            def unlink_after_poll(state_file):
                attempts.append(state_file)
                if len(attempts) == 1:
                    raise busy
                unlink(state_file)

            with mock.patch.object(type(path), 'unlink', autospec=True, side_effect=unlink_after_poll):
                rb.remove_owned_state('host', 'owner')
            self.assertEqual(attempts, [path, path])
            self.assertFalse(path.exists())

    def test_stop_all_continues_after_an_unreachable_session(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(rb, 'BASE_DIR', Path(directory)), \
                mock.patch('sys.stdout', new_callable=io.StringIO) as stdout, \
                mock.patch('sys.stderr', new_callable=io.StringIO) as stderr, ExitStack() as cleanup:
            (rb.BASE_DIR / 'config.json').write_text('{}', encoding='utf-8')
            self.assertEqual(rb.stop_all_sessions(), 0)
            self.assertIn('No bridges.', stdout.getvalue())
            unavailable = cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            unavailable.bind(('127.0.0.1', 0))
            rb.save_state('a-stale', dict(host='a-stale', port=unavailable.getsockname()[1], token='stale'))
            servers = []
            for host, slot in [('host', None), ('host', 'git'), ('other', 'read-only')]:
                server = rb.BridgeServer(host, 'token-for-' + host + str(slot), 0, slot=slot,
                                         read_only=slot == 'read-only')
                cleanup.enter_context(mock.patch.object(server.session, 'start'))
                cleanup.enter_context(mock.patch.object(server.session, 'alive', return_value=True))
                thread = threading.Thread(target=server.run, daemon=True)
                thread.start()
                cleanup.callback(thread.join, 3)
                cleanup.callback(server.stop_event.set)
                servers.append((server, thread))
            deadline = time.monotonic() + 3
            while not all(rb.read_state(server.host, server.slot) for server, _ in servers):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            self.assertEqual(rb.stop_all_sessions(), 1)
            self.assertIn('a-stale: stop failed', stderr.getvalue())
            for server, thread in servers:
                thread.join(3)
                self.assertFalse(thread.is_alive())
                self.assertIsNone(rb.read_state(server.host, server.slot))
                self.assertIn(rb.session_label(server.host, server.slot) + ': stopped', stdout.getvalue())
            self.assertTrue((rb.BASE_DIR / 'config.json').exists())

    def test_slot_options_are_local_and_existing_exec_args_are_unchanged(self):
        parser = rb.build_parser()
        args = parser.parse_args(['exec', '--slot', 'job-a', '--argv', 'host', '["echo","hi"]'])
        self.assertEqual((args.slot, args.argv, args.host, args.command),
                         ('job-a', True, 'host', ['["echo","hi"]']))
        args = parser.parse_args(['exec', 'host', 'echo', '--slot', 'remote-argument'])
        self.assertIsNone(args.slot)
        self.assertEqual(args.command, ['echo', '--slot', 'remote-argument'])
        for op in ('start', 'attach', 'status', 'stop', 'logs', 'put', 'get'):
            operands = ['host', 'local', 'remote'] if op in ('put', 'get') else ['host']
            self.assertEqual(parser.parse_args([op, '--slot', 'job-b'] + operands).slot, 'job-b')
        command, _ = rb.daemon_command('host', 'token', 60, False, slot='job-b')
        args = parser.parse_args(command[command.index('_serve'):])
        self.assertEqual((args.host, args.slot), ('host', 'job-b'))
        for invalid in ('../other', 'Job-B', 'a/b', '', 'a'*33):
            with self.assertRaises(rb.argparse.ArgumentTypeError):
                rb.slot_name(invalid)

    def test_real_capture_and_exit_code_parsing(self):
        s = self.session()
        def write(wrapped):
            begin, end = command_markers(wrapped)
            with s.capture_lock:
                s.capture_chunks.append(begin + '\r\n中文 output\r\n' + end + '7__')
                s.capture_lock.notify_all()
        s.proc.write = write
        self.assertEqual(s.execute('false', 1), (7, '中文 output'))
        self.assertTrue(s.ready)
        self.assertFalse(s.capture_active)

    def test_large_output_and_following_command_keep_session_ready(self):
        s = self.session()
        outputs = ['x' * (3 * 1024 * 1024) + '\r\n', 'second request\r\n']
        def write(wrapped):
            begin, end = command_markers(wrapped)
            payload = begin + '\r\n' + outputs.pop(0) + end + '0__'
            with s.capture_lock:
                s.capture_chunks.extend((payload[:-4], payload[-4:]))
                s.capture_lock.notify_all()
        s.proc.write = write
        rc, output = s.execute('grep -R pattern directory', 10)
        self.assertEqual(rc, 0)
        self.assertEqual(len(output), 3 * 1024 * 1024)
        self.assertTrue(s.ready)
        self.assertEqual(s.execute('echo second request', 10), (0, 'second request'))

    def test_reader_backpressure_with_many_pty_chunks(self):
        s = self.session()
        chunks = queue.Queue()
        def read(_):
            return chunks.get(timeout=5)
        def write(wrapped):
            begin, end = command_markers(wrapped)
            chunks.put(begin + '\r\n')
            for _ in range(768):
                chunks.put('y' * 4096)
            chunks.put('\r\n' + end + '0__')
        s.proc.read = read
        s.proc.write = write
        reader = threading.Thread(target=s._reader_loop)
        reader.start()
        try:
            rc, output = s.execute('large output', 10)
            self.assertEqual(rc, 0)
            self.assertEqual(len(output), 3 * 1024 * 1024)
            self.assertTrue(s.ready)
        finally:
            s.running = False
            with s.capture_lock:
                s.capture_lock.notify_all()
            chunks.put('')
            reader.join(5)
            self.assertFalse(reader.is_alive())

    def test_output_limit_truncates_but_drains_to_marker(self):
        s = self.session()
        def write(wrapped):
            begin, end = command_markers(wrapped)
            with s.capture_lock:
                s.capture_chunks.extend((begin + '\r\n' + '中' * 1000, end + '4__'))
                s.capture_lock.notify_all()
        s.proc.write = write
        with mock.patch.object(rb, 'OUTPUT_LIMIT', 1024):
            rc, output = s.execute('large output', 10)
        self.assertEqual(rc, 4)
        self.assertIn('output truncated', output)
        self.assertLessEqual(len(output.encode('utf-8')), 1120)
        self.assertTrue(s.ready)
        self.assertFalse(s.capture_active)

    def test_slow_output_does_not_invalidate_session(self):
        s = self.session()
        writers = []
        def write(wrapped):
            begin, end = command_markers(wrapped)
            def emit():
                for chunk in (begin + '\r\nfirst line\r\n', 'second line\r\n', end + '0__'):
                    time.sleep(0.02)
                    with s.capture_lock:
                        s.capture_chunks.append(chunk)
                        s.capture_lock.notify_all()
            thread = threading.Thread(target=emit)
            thread.start()
            writers.append(thread)
        s.proc.write = write
        self.assertEqual(s.execute('slow grep', 2), (0, 'first line\nsecond line'))
        for thread in writers:
            thread.join(1)
        self.assertTrue(s.ready)

    def test_heartbeat_uses_real_wrapper_without_interrupt(self):
        s = self.session()
        with mock.patch.object(s, 'wait_for_command', return_value=(0, '')):
            self.assertTrue(s.keepalive_once())
        self.assertIn('( trap - INT; eval :', s.proc.writes[0])
        self.assertEqual(len(s.proc.writes), 1)
        self.assertLess(time.monotonic() - s.last_activity, 2)

    def test_spawn_preserves_working_python_transport(self):
        s = rb.SSHSession('test-host', pty_reader='legacy')
        module = mock.MagicMock()
        with mock.patch.dict(sys.modules, {'winpty': module}), \
                mock.patch.object(threading.Thread, 'start'):
            s.start()
        args, kwargs = module.PtyProcess.spawn.call_args
        self.assertEqual(args, (['ssh', '-o', 'ServerAliveInterval=30', '-o',
                                'ServerAliveCountMax=6', '-o', 'TCPKeepAlive=yes', 'test-host'],))
        self.assertEqual(kwargs['dimensions'], (40, 160))
        self.assertEqual(kwargs['env']['TERM'], 'xterm')


if __name__ == '__main__':
    unittest.main()
