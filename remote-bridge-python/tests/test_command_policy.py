import sys
from pathlib import Path
import socket
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import remote_bridge as rb
from command_policy import PolicyDenied, compile_read_only


class ReadOnlyTests(unittest.TestCase):
    def test_common_queries_and_literal_patterns(self):
        for command in (
            'ls -al /home/mid', 'cat -- /home/mid/example.log',
            'grep -rn --include="*.py" -- "needle$" /home/mid',
            "grep -E 'needle$|rm -rf|$(touch nope)' /home/mid/example.log | head -n20",
            "find /home/mid -maxdepth 3 -name '*.py' -type f -print",
            "find . \\( -name '*.py' -o -name '*.log' \\) -print",
            'wc -l /home/mid/example.log', 'tail -n 30 /home/mid/example.log',
            "stat -c '%s %n' /home/mid/example.log", 'hostname -f', 'pwd',
            'grep -rn needle /home/mid | cut -d : -f 1 | sort -u | uniq -c',
            'echo ready',
        ):
            # Double quotes allow expansion in a real shell; quote regex anchors literally.
            if '"needle$"' in command:
                command = command.replace('"needle$"', "'needle$'")
            with self.subTest(command=command):
                compiled = compile_read_only(command)
                self.assertTrue(compiled.startswith('command '))

    def test_refuse_direct_and_indirect_changes(self):
        for command in (
            'rm file', 'mv a b', 'cp a b', 'touch file', 'mkdir dir', 'chmod 777 file',
            'ln -s a b', 'install file target', 'wget https://example.com', 'curl -o file url',
            'tar -xf archive.tar', 'unzip archive.zip', 'truncate -s0 file',
            'sed -i s/a/b/ file', "awk 'BEGIN {system(\"touch nope\")}'", 'python -c pass',
            "sh -c 'rm file'", 'sudo cat file', 'env cat file', '/bin/rm file',
            'cat file > other', 'cat file >> other', 'cat file | tee other',
            'ls; rm file', 'ls && rm file', 'ls || rm file', 'cat < file',
            'ls $(touch file)', 'ls `touch file`', 'cat $PATH', 'cat "$PATH"',
            'cat <(touch file)', 'ls &', 'ls\ntouch file', 'ls\x00',
            'find . -delete', 'find . -exec rm {} +', 'find . -fprint output',
            'find . -fprintf output %p', 'find . -ok sh {} ;',
            'sort -o output input', 'hostname new-name', 'FOO=x cat file',
            'sort --output=target input', 'uniq input output', 'uniq -c -- input output',
            'grep -Zunknown file', 'grep --made-up-option pattern file',
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyDenied):
                    compile_read_only(command)

    def test_rejection_never_writes_to_pty_or_invalidates_session(self):
        session = rb.SSHSession('host', read_only=True)
        session.ready = True
        with mock.patch.object(session, '_execute_locked') as execute:
            with self.assertRaises(PolicyDenied) as error:
                session.execute('rm -rf /tmp/example', 1)
            execute.assert_not_called()
        self.assertEqual(error.exception.rc, 126)
        self.assertTrue(session.ready)

    def test_optional_mode_and_daemon_propagation(self):
        normal = rb.SSHSession('host')
        with mock.patch.object(normal, '_execute_locked', return_value=(0, '')) as execute:
            normal.execute('touch requested-file', 1)
            execute.assert_called_once_with('touch requested-file', 1)
        args = rb.build_parser().parse_args(['start', 'host', '--read-only'])
        self.assertTrue(args.read_only)
        cmd, _ = rb.daemon_command('host', 'test-token', 60, False, read_only=True)
        self.assertIn('--read-only', cmd)

    def test_interactive_attach_closed_after_initial_preparation(self):
        session = rb.SSHSession('host', read_only=True)
        session.check_attach_policy()  # Initial manual authentication is permitted.
        session.ever_prepared = True
        with self.assertRaises(PolicyDenied):
            session.check_attach_policy()

    def test_rpc_cannot_disable_daemon_policy(self):
        session = rb.SSHSession('host', read_only=True)
        session.ready = True
        server = rb.BridgeServer.__new__(rb.BridgeServer)
        server.host, server.token, server.session = 'host', 'test-token', session
        left, right = socket.socketpair()
        with left, right, mock.patch.object(session, '_execute_locked') as execute:
            worker = threading.Thread(target=server.handle, args=(left,))
            worker.start()
            right.settimeout(2)
            rb.send_json(right, dict(token='test-token', op='exec', command='mkdir new-dir',
                                     timeout=1, read_only=False))
            response = rb.json.loads(rb.recv_line(right))
            worker.join(2)
            self.assertFalse(worker.is_alive())
            execute.assert_not_called()
        self.assertEqual(response['rc'], 126)
        self.assertIn('read-only policy', response['error'])
        self.assertTrue(session.ready)


if __name__ == '__main__':
    unittest.main()
