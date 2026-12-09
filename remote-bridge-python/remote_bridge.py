#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Windows SSH bridge: the user's pywinpty/getwch transport, frozen-app support.

PTY bytes are logged only when transfer tracing is enabled, after manual login.
"""
import argparse
import codecs
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
from importlib.metadata import PackageNotFoundError, version as distribution_version
import inspect
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import queue
import re
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from command_policy import PolicyDenied, compile_read_only
import file_transfer as transfer

BASE_DIR = Path.home() / '.remote_bridge_pyexe'
DEFAULT_TIMEOUT = 600
BUFFER_LIMIT = 128 * 1024 * 1024
OUTPUT_LIMIT = 32 * 1024 * 1024
CAPTURE_QUEUE_LIMIT = 512 * 1024
PENDING_LIMIT = 256 * 1024
RECOVERY_INTERRUPT_TIMEOUT = 3
RECOVERY_PROBE_TIMEOUT = 3
PTY_WRITE_TIMEOUT = 20
PTY_REPLY_TIMEOUT = 15
PTY_WRITE_BATCH_BYTES = 768
CLEANUP_RECOVERY_TIMEOUT = 1.5
DEFAULT_PTY_READER = 'incremental'
VERSION = '1.9.5'
FAST_PYWINPTY_VERSION = '3.1.2'
FILE_TRANSFER_OPS = ('transfer', 'put', 'get', 'put_fast', 'get_fast')
LOG = logging.getLogger('remote_bridge')
LOG.addHandler(logging.NullHandler())


class CommandFailure(RuntimeError):
    def __init__(self, message, rc=255, recovered=False, output=''):
        super().__init__(message)
        self.rc = rc
        self.recovered = recovered
        self.output = output


class MissingStartMarker(RuntimeError):
    """The exit marker arrived, but the output boundaries cannot be trusted."""


def time_left(deadline, limit=None):
    if deadline is None:
        return limit
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('PTY operation deadline exceeded')
    return remaining if limit is None else min(remaining, limit)


def _forward_pty_output(address, pty, blocking):
    """Lossless replacement for pywinpty's three-argument socket forwarder."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        try:
            client.connect(address)
            while True:
                data = pty.read(blocking=blocking)
                if data:
                    client.sendall(data.encode('utf-8', errors='replace'))
                if pty.iseof():
                    return
                if not data:
                    time.sleep(0.001)
        except Exception as exc:
            LOG.warning('pty_forwarder_closed type=%s', type(exc).__name__)


def configure_pty_forwarder(pty_class):
    """Only adapt the known pywinpty helper contract; keep other backends intact."""
    module = sys.modules.get(getattr(pty_class, '__module__', ''))
    if module is None or not module.__name__.startswith('winpty.'):
        return False
    forward = getattr(module, '_read_in_thread', None)
    if forward is _forward_pty_output:
        return True
    try:
        if tuple(inspect.signature(forward).parameters) != ('address', 'pty', 'blocking'):
            return False
    except (TypeError, ValueError):
        return False
    module._read_in_thread = _forward_pty_output
    return True


def pywinpty_version():
    try:
        return distribution_version('pywinpty')
    except PackageNotFoundError:
        return 'unknown'


def host_key(host):
    return re.sub(r'[^A-Za-z0-9_.-]', '_', host) + '-' + hashlib.sha1(
        host.encode('utf-8')).hexdigest()[:8]


def slot_name(value):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', value):
        raise argparse.ArgumentTypeError('slot must be 1–32 lowercase letters, digits, underscores or hyphens, starting with a letter or digit')
    return value


def session_dir(slot=None):
    return BASE_DIR if slot is None else BASE_DIR / 'slots' / ('slot-' + slot_name(slot))


def session_label(host, slot=None):
    return host if slot is None else '{} [slot={}]'.format(host, slot)


def state_path(host, slot=None):
    return session_dir(slot) / (host_key(host) + '.json')


def log_path(host, slot=None):
    return session_dir(slot) / (host_key(host) + '.log')


def read_state(host, slot=None):
    try:
        state = json.loads(state_path(host, slot).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return state if isinstance(state, dict) else None


def save_state(host, value, slot=None):
    write_json(state_path(host, slot), value)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.' + secrets.token_hex(6) + '.tmp')
    try:
        tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        os.replace(tmp, path)
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink()


def remove_owned_state(host, token, slot=None):
    for _ in range(5):
        state = read_state(host, slot)
        if not state or state.get('token') != token:
            return
        try:
            state_path(host, slot).unlink()
            return
        except OSError as exc:
            # A Windows CLI poll can temporarily hold the file open without
            # delete sharing. Recheck ownership before trying again.
            if getattr(exc, 'winerror', None) not in (5, 32, 33):
                return
            time.sleep(0.025)


def configure_log(host, debug, slot=None):
    handler = RotatingFileHandler(str(log_path(host, slot)), maxBytes=2 * 1024 * 1024,
                                  backupCount=2, encoding='utf-8')
    handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    LOG.addHandler(handler)
    LOG.setLevel(logging.DEBUG if debug else logging.INFO)


@contextlib.contextmanager
def claim_session(host, slot):
    """Hold a Windows file lock for the daemon's lifetime; release on exit/crash."""
    import msvcrt
    directory = session_dir(slot)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / (host_key(host) + '.lock')).open('a+b') as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise RuntimeError(session_label(host, slot) + ': another daemon is starting or running') from exc
        yield


def session_states():
    paths = sorted(BASE_DIR.glob('*.json')) + sorted(BASE_DIR.glob('slots/slot-*/*.json'))
    for path in paths:
        try:
            state = json.loads(path.read_text(encoding='utf-8'))
            host, slot = state['host'], state.get('slot')
            if path != state_path(host, slot):
                continue
        except (OSError, ValueError, KeyError, TypeError, AttributeError, argparse.ArgumentTypeError):
            continue
        yield host, slot, state


def list_sessions():
    for host, slot, _ in session_states():
        yield host, slot


def copy_endpoint(value):
    # Windows absolute and drive-relative paths both use a one-letter drive.
    if re.match(r'^[A-Za-z]:', value):
        return None
    match = re.fullmatch(r'([A-Za-z0-9_][A-Za-z0-9_.@-]*|\[[^\[\]/\\]+\])(?:#([^:/\\]*))?:(.*)',
                         value, flags=re.DOTALL)
    if not match:
        return None
    selector, slot, path = match.groups()
    return selector.strip('[]'), slot_name(slot) if slot is not None else None, path


def copy_session(selector, slot):
    if slot is not None:
        return selector, slot
    matches = {(host, name) for host, name in list_sessions() if host == selector or name == selector}
    if (selector, None) in matches and all(host == selector for host, _ in matches):
        return selector, None
    if len(matches) > 1:
        raise ValueError('multiple sessions match {!r}; use HOST#SLOT:/path or --slot'.format(selector))
    return next(iter(matches), (selector, None))


class TerminalControlFilter:
    """Strip terminal sequences while preserving parser state across PTY chunks."""
    def __init__(self):
        self.state = 'text'

    def feed(self, text):
        result = []
        for char in text:
            if self.state == 'escape':
                if char == '[':
                    self.state = 'csi'
                elif char in ']PX^_':
                    self.state = 'string'
                elif char in '()*+-./#%':
                    self.state = 'designation'
                else:
                    self.state = 'text'
                continue
            if self.state == 'designation':
                self.state = 'text'
                continue
            if self.state == 'csi':
                if char == '\x1b':
                    self.state = 'escape'
                elif '@' <= char <= '~':
                    self.state = 'text'
                continue
            if self.state == 'string':
                if char in ('\x07', '\x9c'):
                    self.state = 'text'
                elif char == '\x1b':
                    self.state = 'string_escape'
                continue
            if self.state == 'string_escape':
                self.state = 'text' if char == '\\' else 'string'
                continue
            if char == '\x1b':
                self.state = 'escape'
            elif char == '\x9b':
                self.state = 'csi'
            elif char in ('\x90', '\x98', '\x9d', '\x9e', '\x9f'):
                self.state = 'string'
            elif char in ('\r', '\n', '\t', '\b') or (ord(char) >= 32 and not 127 <= ord(char) <= 159):
                result.append(char)
        return ''.join(result)


def plain_command_output(text):
    """Make command results plain text; never use this on interactive login."""
    result = []
    for char in TerminalControlFilter().feed(text):
        if char == '\b':
            if result and result[-1] not in ('\n', '\t'):
                result.pop()
        elif char != '\r':
            result.append(char)
    return ''.join(result)


def benchmark_pty(pty_class):
    """Measure the same PTY output path without SSH or file transfer framing."""
    records = ['RB{:08x}{}'.format(index, 'x' * 118) for index in range(16384)]
    marker = 'RB_END_' + secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix='remote-bridge-pty-') as directory:
        Path(directory, 'probe.txt').write_bytes(('\r\n'.join(records + [marker]) + '\r\n').encode('ascii'))
        started = time.monotonic()
        deadline = started + 120
        proc = pty_class.spawn([os.environ.get('COMSPEC') or 'cmd.exe', '/d', '/c', 'type', 'probe.txt'],
                               cwd=directory, dimensions=(40, 160))
        output = bytearray()
        try:
            with proc.fileobj as reader:
                end = marker.encode('ascii')
                while True:
                    reader.settimeout(time_left(deadline))
                    chunk = reader.recv(65536)
                    if not chunk:
                        raise RuntimeError('PTY closed before the benchmark finished')
                    boundary = max(0, len(output) - len(end) + 1)
                    output.extend(chunk)
                    if output.find(end, boundary) >= 0:
                        break
                    if len(output) > 8 * 1024 * 1024:
                        raise RuntimeError('unexpected PTY benchmark output size')
            elapsed = time.monotonic() - started
        finally:
            with contextlib.suppress(OSError):
                proc.terminate(force=True)
    received = re.findall(r'RB[0-9a-f]{8}x{118}(?!x)', plain_command_output(output.decode('utf-8', 'replace')))
    if received != records:
        raise RuntimeError('PTY benchmark integrity check failed ({} of {} records received)'.format(
            len(received), len(records)))
    size = 128 * len(records)
    print('Local PTY: {} payload bytes in {:.3f} s ({:.1f} KiB/s), integrity OK'.format(
        size, elapsed, size / max(elapsed, 1e-9) / 1024))


def pty_write_probe(token):
    print('@' + token + ':ready@', flush=True)
    for line in sys.stdin.buffer:
        payload = line.rstrip(b'\r\n')
        print('@{}:{}@'.format(token, hashlib.sha256(payload).hexdigest()), flush=True)
    return 0


def benchmark_pty_write(pty_class):
    """Measure native input and verified child reply separately, without SSH."""
    token = secrets.token_hex(12)
    child = [sys.executable]
    if not getattr(sys, 'frozen', False):
        child.extend(['-u', str(Path(__file__).resolve())])
    child.extend(['_pty_write_probe', token])
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT='1')
    session = SSHSession('local-write-benchmark', keepalive=0)
    session.proc = pty_class.spawn(child, env=env, dimensions=(40, 240))
    session.running = session.raw_pty_reader = True
    session.capture_start()
    threading.Thread(target=session._reader_loop, daemon=True).start()
    deadline = time.monotonic() + 120
    try:
        ready = '@' + token + ':ready@'
        session.wait_for(lambda data: True if ready in plain_command_output(data) else None, time_left(deadline))
        for size in (64, 143, 200):
            write_ms = []
            reply_ms = []
            for sample in range(5):
                payload = (secrets.token_hex(12) + str(sample)).ljust(size - 1, 'x')
                digest = hashlib.sha256(payload.encode('ascii')).hexdigest()
                marker = re.compile('@' + token + r':([0-9a-f]{64})@')
                session.capture_start()
                started = time.perf_counter()
                session.write_managed(payload + '\r', 'benchmark', deadline)
                written = time.perf_counter()
                match = session.wait_for(lambda data: marker.search(plain_command_output(data)),
                                         time_left(deadline, PTY_REPLY_TIMEOUT))
                if match.group(1) != digest:
                    raise RuntimeError('local PTY input checksum mismatch at {} bytes'.format(size))
                write_ms.append((written - started) * 1000)
                reply_ms.append((time.perf_counter() - written) * 1000)
            print('Local PTY write: {} bytes incl. Enter, {}/{} verified, '
                  'write avg/max {:.1f}/{:.1f} ms, reply avg/max {:.1f}/{:.1f} ms'.format(
                      size, len(write_ms), 5, sum(write_ms) / 5, max(write_ms),
                      sum(reply_ms) / 5, max(reply_ms)))
    finally:
        session.close()


def recv_line(sock, chunk_size=1):
    data = bytearray()
    while True:
        ch = sock.recv(chunk_size)
        if not ch:
            raise ConnectionError('connection closed before complete response')
        if b'\n' in ch:
            # Chunked reads are only used for single-response JSON requests.
            data.extend(ch.split(b'\n', 1)[0])
            if len(data) > BUFFER_LIMIT:
                raise RuntimeError('protocol message too large')
            return data.decode('utf-8')
        data.extend(ch)
        if len(data) > BUFFER_LIMIT:
            raise RuntimeError('protocol message too large')


def send_json(sock, obj):
    payload = (json.dumps(obj, ensure_ascii=False) + '\n').encode('utf-8')
    if len(payload) > BUFFER_LIMIT:
        raise RuntimeError('protocol message too large')
    sock.sendall(payload)


def request(host, op, *, slot=None, state=None, **kwargs):
    if state is None:
        state = read_state(host, slot)
    if not state:
        raise RuntimeError(session_label(host, slot) + ': bridge is not running')
    port, token = state.get('port'), state.get('token')
    if type(port) is not int or not 1 <= port <= 65535 or not isinstance(token, str) or not token:
        raise RuntimeError(session_label(host, slot) + ': invalid bridge state')
    # Connection timeout is separate from the remote operation timeout.
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        wait = 10
        if op == 'prepare':
            wait = 15
        elif op == 'exec':
            limit = kwargs.get('timeout', DEFAULT_TIMEOUT)
            # Leave room to transfer/parse a large response after the command ends.
            wait = None if limit == 0 else limit + 120
        sock.settimeout(wait)
        send_json(sock, dict(token=token, op=op, **kwargs))
        return json.loads(recv_line(sock, chunk_size=65536))


@contextlib.contextmanager
def stream_request(host, op, timeout, *, slot=None, **kwargs):
    state = read_state(host, slot)
    if not state or not state.get('port') or not state.get('token'):
        raise RuntimeError(session_label(host, slot) + ': bridge is not running')
    with socket.create_connection(('127.0.0.1', state['port']), timeout=5) as sock:
        if op in FILE_TRANSFER_OPS:
            # Also bound the separate CLI process if native code stalls the daemon.
            wait = transfer.FILE_RPC_IDLE_TIMEOUT
        else:
            wait = None if timeout == 0 else timeout + transfer.TRANSFER_IDLE_TIMEOUT
        sock.settimeout(wait)
        send_json(sock, dict(token=state['token'], op=op, timeout=timeout, **kwargs))
        with sock.makefile('rb') as reader:
            yield reader, lambda frame: send_json(sock, frame)


def wrap_command(command, token):
    # Split markers so echoed input cannot forge completion.
    return ("( trap ':' INT; printf '\\r\\n%s%s\\r\\n' '__REMOTE_BRIDGE_BEGIN_' '{token}__'; "
            "( trap - INT; eval {command} ) </dev/null; __rb_rc=$?; "
            "printf '\\r\\n%s%s%s__\\r\\n' '__REMOTE_BRIDGE_END_' '{token}_' \"$__rb_rc\" )\r").format(
                token=token, command=shlex.quote(command))


def packet_fragments(command):
    # Encode shell control characters and backslashes for POSIX printf %b.
    # Each fragment becomes a complete shell assignment, never a continuation.
    # Reserve space for the assignment, nonce and acknowledgement command.
    limit = transfer.FRAGMENT_LINE_BYTES - 52
    piece = ''
    for char in command:
        if char == chr(92):
            char = char * 2
        elif not char.isascii() or ord(char) < 32 or ord(char) == 127:
            char = ''.join(chr(92) + '{:04o}'.format(byte) for byte in char.encode('utf-8'))
        if len(shlex.quote(piece + char)) > limit:
            yield shlex.quote(piece)
            piece = ''
        piece += char
    if piece:
        yield shlex.quote(piece)


def packed_command(token, with_input=False):
    # Split the delimiters and the nonce in the input so echoes cannot match.
    return ("(trap : INT;printf '\\n@%s@\\n' {token};"
            "(trap - INT;eval \"$(printf %b \"$_rbd\")\"){stdin};"
            "printf '\\n@%s:%s__\\n' {token} \"$?\")\r").format(
                token=token, stdin='' if with_input else '</dev/null')


def ping(host, slot=None):
    try:
        result = request(host, 'ping', slot=slot)
        return result if result.get('ok') else None
    except (OSError, ValueError, RuntimeError):
        return None


class SSHSession:
    def __init__(self, host, keepalive=60, read_only=False, pty_reader=DEFAULT_PTY_READER, git_bash=None,
                 trace_pty=False):
        self.host = host
        self.keepalive = keepalive
        self.read_only = read_only
        self.pty_reader = pty_reader
        self.trace_pty = trace_pty
        self.pty_echo = None
        self.git_bash = git_bash
        self.ssh_client = git_ssh_client(git_bash)
        self.ever_prepared = False
        self.proc = None
        self.running = False
        self.ready = False
        self.attach_socket = None
        self.attach_lock = threading.Lock()
        self.pending = bytearray()
        self.exec_lock = threading.Lock()
        self.capture_lock = threading.Condition()
        self.capture_active = False
        self.capture_streaming = False
        self.capture_chunks = []
        self.capture_size = 0
        self.capture_error = None
        self.last_activity = time.monotonic()
        self.last_keepalive = None
        self.keepalive_count = 0
        self.keepalive_failures = 0
        self.command_active = False
        self.file_operation = None
        self.file_operation_timeout = None
        self.last_file_operation = None
        self.command_phase = 'idle'
        self.command_started = None
        self.command_input_bytes = 0
        self.command_timeout = None
        self.begin_seen = False
        self.end_seen = False
        self.last_command_phase = None
        self.last_pty_output = None
        self.recovering = False
        self.recovery_count = 0
        self.recovery_failures = 0
        self.last_recovery = None
        self.needs_attach = False
        self._recovery_tail = ''
        self.raw_pty_reader = False
        self.pywinpty_version = None
        self.reader_error = None
        self.pty_bytes = 0
        self.decode_replacements = 0
        self.stop_event = threading.Event()
        self._write_queue = None
        self.write_stalled = False
        self._staged_packet = None
        self._trace_prefix = bytearray()
        self._last_trace_prefix = b''

    def start(self):
        self._start_winpty()
        self.running = True
        threading.Thread(target=self._reader_loop, daemon=True).start()
        threading.Thread(target=self._keepalive_loop, daemon=True).start()

    def _start_winpty(self):
        from winpty import PtyProcess
        self.pywinpty_version = pywinpty_version()
        incremental = self.pty_reader == 'incremental'
        if incremental and not configure_pty_forwarder(PtyProcess):
            raise RuntimeError('incremental PTY reader is unavailable with this pywinpty; run remote-bridge doctor')
        env = os.environ.copy()
        env['TERM'] = 'xterm'
        # Protocol-level heartbeats also run while a long foreground command
        # prevents insertion of our shell-level heartbeat.
        ssh_args = ['-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=6',
                    '-o', 'TCPKeepAlive=yes']
        if self.git_bash is None:
            command = ['ssh', *ssh_args, self.host]
        else:
            # Bash replaces itself with its SSH client, keeping a single
            # interactive session and passing the host as an argument.
            command = [str(self.git_bash), '--noprofile', '--norc', '-c', 'exec "$@"',
                       'remote-bridge', Path(self.ssh_client).as_posix(), *ssh_args, '--', self.host]
        self.proc = PtyProcess.spawn(command, env=env, dimensions=(40, 160))
        self.raw_pty_reader = incremental and isinstance(getattr(self.proc, 'fileobj', None), socket.socket)
        if incremental and not self.raw_pty_reader:
            raise RuntimeError('incremental PTY reader could not open its output socket')
        LOG.info('ssh_started pywinpty=%s pty_reader=%s incremental_reader=%s',
                 self.pywinpty_version, self.pty_reader, self.raw_pty_reader)

    def alive(self):
        try:
            return self.running and self.proc is not None and self.proc.isalive()
        except Exception:
            return False

    def write(self, text):
        if not self.alive():
            raise RuntimeError('SSH session is not alive')
        return self.proc.write(text)

    def _managed_writer(self):
        while True:
            job = self._write_queue.get()
            if job is None or self.write_stalled:
                return
            text, framing, offset, wire_offset, response, done = job
            started = time.perf_counter()
            accepted = 0
            try:
                wire = text.encode('ascii')
                while accepted < len(wire) and not self.write_stalled:
                    pending = wire[accepted:]
                    if self.trace_pty and self.ever_prepared:
                        LOG.debug('pty_write framing=%s offset=%s wire_offset=%d bytes=%d hex=%s',
                                  framing, offset, wire_offset + accepted, len(pending), pending[:32].hex(' '))
                    written = self.write(pending.decode('ascii'))
                    if written is None:
                        written = len(pending)
                    if type(written) is not int or not 0 < written <= len(pending):
                        raise OSError('PTY write returned an invalid byte count')
                    if written < len(pending):
                        LOG.warning('pty_short_write framing=%s requested=%d accepted=%d',
                                    framing, len(pending), written)
                    accepted += written
                response.append(accepted)
            except Exception as exc:
                response.append(exc)
            finally:
                elapsed_ms = (time.perf_counter() - started) * 1000
                if offset is not None:
                    LOG.debug('data_write offset=%d wire_offset=%d bytes=%d accepted=%d elapsed_ms=%.1f',
                              offset, wire_offset, len(text), accepted, elapsed_ms)
                else:
                    LOG.debug('pty_write_done framing=%s bytes=%d accepted=%d elapsed_ms=%.1f',
                              framing, len(text), accepted, elapsed_ms)
                done.set()

    def write_managed(self, text, framing, deadline=None, *, offset=None, wire_offset=0):
        # A blocked native write must not keep a request or cleanup alive.
        if self.write_stalled or not self.alive():
            raise RuntimeError('SSH session is not available for PTY writes')
        wait = time_left(deadline, PTY_WRITE_TIMEOUT)
        if self._write_queue is None:
            self._write_queue = queue.Queue(maxsize=1)
            threading.Thread(target=self._managed_writer, daemon=True).start()
        response, done = [], threading.Event()
        self._write_queue.put_nowait((text, framing, offset, wire_offset, response, done))
        if not done.wait(wait):
            self.write_stalled = True
            # This write may still arrive. Never issue another command on this PTY.
            self.ready = self.running = False
            LOG.warning('pty_write_stalled framing=%s offset=%s wire_offset=%d bytes=%d',
                        framing, offset, wire_offset, len(text))
            with self.capture_lock:
                self.capture_lock.notify_all()
            raise TimeoutError('native PTY write stalled in ' + framing)
        result = response[0]
        if isinstance(result, Exception):
            raise result
        return result

    def write_data(self, lines, offset, deadline, *, framing='data'):
        batch = []
        size = wire_offset = 0
        for line in lines:
            length = len(line) + 1
            if length > transfer.FRAGMENT_LINE_BYTES or '\r' in line or '\n' in line:
                raise ValueError('line exceeds PTY input budget or contains a line break')
            if size + length > PTY_WRITE_BATCH_BYTES:
                self.write_managed(''.join(batch), framing, deadline, offset=offset, wire_offset=wire_offset)
                wire_offset += size
                batch.clear()
                size = 0
            batch.append(line + '\r')
            size += length
        if batch:
            self.write_managed(''.join(batch), framing, deadline, offset=offset, wire_offset=wire_offset)
        return wire_offset + size

    def trace_pty_read(self, data):
        if self.trace_pty and self.ever_prepared:
            with self.capture_lock:
                if self.capture_active:
                    self._trace_prefix.extend(data[:128 - len(self._trace_prefix)])

    def trace_failure(self, reason, output=None):
        if self.trace_pty and self.ever_prepared:
            with self.capture_lock:
                raw = self._last_trace_prefix if output is not None else bytes(self._trace_prefix)
            LOG.debug('pty_failure framing=%s raw_hex=%s raw_repr=%r', reason, raw.hex(' '), raw)
            if output is not None:
                LOG.debug('pty_failure framing=%s rendered_repr=%r', reason, output.encode('utf-8')[:128])

    def _reader_loop(self):
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        reason = 'stopped'
        try:
            while self.running:
                try:
                    if self.raw_pty_reader:
                        data = self.proc.fileobj.recv(65536)
                        if not data:
                            raise EOFError
                        self.trace_pty_read(data)
                        text = decoder.decode(data)
                    else:
                        text = self.proc.read(4096)
                        self.trace_pty_read(text.encode('utf-8', errors='replace'))
                except UnicodeDecodeError as exc:
                    # A backend that has already consumed malformed bytes must
                    # not kill the entire persistent session for display data.
                    encoding = transfer.remote_text_encoding(exc.object)
                    text = exc.object.decode(encoding, errors='replace')
                except EOFError:
                    reason = 'eof'
                    break
                if not text:
                    continue
                text = text.encode('utf-8', errors='replace').decode('utf-8')
                payload = text.encode('utf-8')
                self.pty_bytes += len(payload)
                self.decode_replacements += text.count('\ufffd')
                self.last_activity = time.monotonic()
                self.last_pty_output = self.last_activity
                with self.capture_lock:
                    if self.capture_active and not self.capture_error:
                        if self.capture_streaming:
                            # Bound queued PTY data while the command consumer drains it.
                            while (self.capture_active and self.capture_streaming and self.running
                                   and self.capture_size >= CAPTURE_QUEUE_LIMIT):
                                self.capture_lock.wait(0.5)
                        if self.capture_active:
                            self.capture_size += len(payload)
                            if not self.capture_streaming and self.capture_size > 2 * 1024 * 1024:
                                self.capture_error = 'shell preparation output exceeds 2 MiB'
                            else:
                                self.capture_chunks.append(text)
                    self.capture_lock.notify_all()
                with self.attach_lock:
                    conn = self.attach_socket
                    if conn is None and not self.ready:
                        self.pending.extend(payload)
                        if len(self.pending) > PENDING_LIMIT:
                            del self.pending[:-PENDING_LIMIT]
                    elif conn is not None:
                        try:
                            conn.sendall(payload)
                        except OSError:
                            self.attach_socket = None
                            with contextlib.suppress(OSError):
                                conn.shutdown(socket.SHUT_RDWR)
                LOG.debug('pty_output_received')
        except Exception as exc:
            reason = type(exc).__name__
            self.reader_error = reason
            LOG.error('pty_reader_failed type=%s', type(exc).__name__)
        finally:
            try:
                process_alive = bool(self.proc and self.proc.isalive())
            except Exception:
                process_alive = False
            self.running = False
            self.ready = False
            self.stop_event.set()
            with self.capture_lock:
                self.capture_lock.notify_all()
            with self.attach_lock:
                if self.attach_socket is not None:
                    with contextlib.suppress(OSError):
                        self.attach_socket.shutdown(socket.SHUT_RDWR)
            LOG.info('ssh_output_closed reason=%s process_alive=%s bytes=%d replacements=%d',
                     reason, process_alive, self.pty_bytes, self.decode_replacements)

    def attach(self, conn):
        if not self.exec_lock.acquire(blocking=False):
            raise RuntimeError('session is busy')
        try:
            self.check_attach_policy()
            with self.attach_lock:
                if self.attach_socket is not None:
                    raise RuntimeError('another terminal is already attached')
                self.ready = False
                self.needs_attach = False
                self.pty_echo = None
                self._staged_packet = None
                # OK and the initial prompt must not race with the reader.
                conn.sendall(b'OK\n')
                if self.pending:
                    conn.sendall(self.pending)
                    self.pending.clear()
                self.attach_socket = conn
            LOG.info('terminal_attached')
            decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
            while self.alive():
                data = conn.recv(4096)
                if not data:
                    break
                text = decoder.decode(data)
                if text:
                    self.write(text)
                    self.last_activity = time.monotonic()
                    if '\r' in text or '\n' in text:
                        LOG.debug('enter_written_to_pty')
        finally:
            with self.attach_lock:
                if self.attach_socket is conn:
                    self.attach_socket = None
            self.last_activity = time.monotonic()
            self.exec_lock.release()
            LOG.info('terminal_detached')

    def check_attach_policy(self):
        if self.read_only and self.ever_prepared:
            raise PolicyDenied('read-only policy: interactive attach is disabled after login; '
                               'stop/start for a new manual login')

    def capture_start(self, streaming=False):
        with self.capture_lock:
            self._trace_prefix.clear()
            self.capture_chunks = []
            self.capture_size = 0
            self.capture_error = None
            self.capture_streaming = streaming
            self.capture_active = True

    def capture_stop(self):
        with self.capture_lock:
            self._last_trace_prefix = bytes(self._trace_prefix)
            self.capture_active = False
            self.capture_streaming = False
            self.capture_chunks = []
            self.capture_size = 0
            self.capture_error = None
            self.capture_lock.notify_all()

    def wait_for(self, predicate, timeout):
        deadline = time.monotonic() + timeout if timeout else None
        with self.capture_lock:
            while True:
                if self.capture_error:
                    raise RuntimeError(self.capture_error)
                result = predicate(''.join(self.capture_chunks))
                if result is not None:
                    return result
                if not self.alive():
                    raise RuntimeError('SSH session closed')
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise TimeoutError('remote operation timed out')
                self.capture_lock.wait(0.5 if remaining is None else min(remaining, 0.5))

    def wait_for_command(self, begin, end, timeout):
        """Consume PTY chunks once, keeping only bounded output and a marker tail."""
        deadline = time.monotonic() + timeout if timeout else None
        end_pattern = re.compile(re.escape(end) + r'([0-9]+)__')
        phase = 'begin'
        buffer = ''
        output_parts = []
        output_bytes = 0
        truncated = False
        control_filter = TerminalControlFilter()
        self.command_phase = 'waiting_begin'

        def append_output(value):
            nonlocal output_bytes, truncated
            if not value:
                return
            encoded = value.encode('utf-8')
            remaining = OUTPUT_LIMIT - output_bytes
            if len(encoded) > remaining:
                truncated = True
                encoded = encoded[:remaining]
                value = encoded.decode('utf-8', errors='ignore')
            if value:
                output_parts.append(value)
                output_bytes += len(value.encode('utf-8'))

        def format_output():
            output = plain_command_output(''.join(output_parts).strip('\r\n'))
            if truncated:
                output += '\n[remote-bridge: output truncated at 32 MiB]'
            return output

        while True:
            with self.capture_lock:
                if self.capture_error:
                    raise RuntimeError(self.capture_error)
                chunks = self.capture_chunks
                self.capture_chunks = []
                self.capture_size = 0
                self.capture_lock.notify_all()
                if not chunks:
                    if not self.alive():
                        raise RuntimeError('SSH session closed')
                    remaining = None if deadline is None else deadline - time.monotonic()
                    if remaining is not None and remaining <= 0:
                        if phase == 'output':
                            append_output(buffer)
                        error = TimeoutError('remote operation timed out')
                        error.output = format_output()
                        raise error
                    self.capture_lock.wait(0.5 if remaining is None else min(remaining, 0.5))
                    continue
            for chunk in chunks:
                buffer += control_filter.feed(chunk)
                if phase == 'begin':
                    pos = buffer.find(begin)
                    if pos < 0:
                        if end_pattern.search(buffer):
                            self.end_seen = True
                            raise MissingStartMarker('remote exit marker arrived without a start marker')
                        buffer = buffer[-(max(len(begin), len(end) + 5) - 1):]
                        continue
                    buffer = buffer[pos + len(begin):]
                    phase = 'output'
                    self.begin_seen = True
                    self.command_phase = 'waiting_end'
                    LOG.info('command_begin_seen')
                match = end_pattern.search(buffer)
                if match:
                    self.end_seen = True
                    self.command_phase = 'formatting_output'
                    LOG.info('command_end_seen rc=%s', match.group(1))
                    append_output(buffer[:match.start()])
                    return int(match.group(1)), format_output()
                # Retain a short suffix so an end marker split between reads is found.
                keep = len(end) + 32
                if len(buffer) > keep:
                    append_output(buffer[:-keep])
                    buffer = buffer[-keep:]
            if deadline is not None and time.monotonic() >= deadline:
                if phase == 'output':
                    append_output(buffer)
                error = TimeoutError('remote operation timed out')
                error.output = format_output()
                raise error

    def verify_echo_off(self, timeout):
        self.pty_echo = None
        nonce = secrets.token_hex(8)
        pattern = re.compile(r'@' + nonce + r'\{\n(.*?)\n@' + nonce + r'\}', re.DOTALL)
        deadline = time.monotonic() + timeout
        self.capture_start()
        try:
            self.write_managed("if test -t 0;then stty -echo -echonl;fi;printf '\\n@%s{{\\n' {0};"
                               "if test -t 0;then LC_ALL=C stty -a;else printf 'no-tty\\n';fi;"
                               "printf '\\n@%s}}\\n' {0}\r".format(nonce),
                               'echo_probe', deadline)
            match = self.wait_for(lambda text: pattern.search(plain_command_output(text)), time_left(deadline))
            flags = match.group(1)
            flag = re.search(r'(?:^|[\s;])(-?echo)(?=[\s;]|$)', flags)
            self.pty_echo = 'unconfirmed'
            if flags.strip() == 'no-tty':
                self.pty_echo = 'no-tty'
            elif flag:
                self.pty_echo = 'off' if flag.group(1) == '-echo' else 'on'
            LOG.info('pty_echo status=%s', self.pty_echo)
            if self.pty_echo not in ('off', 'no-tty'):
                raise RuntimeError('remote stty did not confirm echo is disabled')
        except Exception:
            self.trace_failure('echo_probe')
            raise
        finally:
            self.capture_stop()

    def prepare(self):
        with self.exec_lock:
            self.ready = False
            self._staged_packet = None
            self.verify_echo_off(8)
            self.ready = True
            self.ever_prepared = True
            self.needs_attach = False
            self.pending.clear()
            self.last_activity = time.monotonic()
            LOG.info('shell_ready keepalive_seconds=%s', self.keepalive)

    def _wait_for_recovery_marker(self, pattern, timeout):
        """Drain old command output without retaining it or trusting a prompt."""
        deadline = time.monotonic() + timeout
        tail = self._recovery_tail
        while True:
            with self.capture_lock:
                chunks = self.capture_chunks
                self.capture_chunks = []
                self.capture_size = 0
                self.capture_lock.notify_all()
                if not chunks:
                    if not self.alive():
                        return False
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    self.capture_lock.wait(min(remaining, 0.1))
                    continue
            for chunk in chunks:
                tail += self._recovery_filter.feed(chunk)
                if pattern.search(tail):
                    self._recovery_tail = tail[-512:]
                    return True
                tail = tail[-512:]
                self._recovery_tail = tail
            if time.monotonic() >= deadline:
                return False

    def _recover_locked(self, end, deadline=None):
        """Cancel a managed wrapper; probe only after its end marker is observed."""
        self.ready = False
        self.recovering = True
        self.needs_attach = False
        self.pty_echo = None
        self._staged_packet = None
        self._recovery_tail = ''
        self._recovery_filter = TerminalControlFilter()
        self.command_phase = 'recovering'
        restored = False
        LOG.info('shell_recovery_started')
        try:
            if not self.alive():
                return False
            with self.capture_lock:
                self.capture_error = None
            pattern = re.compile(re.escape(end) + r'[0-9]{1,3}__')
            # A slow end marker might already be in the queue; no interruption needed.
            finished = self._wait_for_recovery_marker(pattern, time_left(deadline, 0.25))
            for _ in range(2):
                if finished or not self.alive():
                    break
                self.write_managed('\x03', 'interrupt', deadline)
                finished = self._wait_for_recovery_marker(pattern, time_left(deadline, RECOVERY_INTERRUPT_TIMEOUT))
            if not finished or not self.alive():
                return False
            # No further shell input is sent until the managed wrapper has ended.
            self.capture_start(streaming=True)
            self._recovery_tail = ''
            self._recovery_filter = TerminalControlFilter()
            part = secrets.token_hex(16)
            marker = '__REMOTE_BRIDGE_RECOVERED_' + part + '__'
            self.write_managed("( ! test -t 0 || stty sane -echo -echonl ) && printf '\\n%s%s\\n' "
                               "'__REMOTE_BRIDGE_RECOVERED_' '" + part + "__'\r", 'recovery', deadline)
            if not self._wait_for_recovery_marker(re.compile(re.escape(marker)),
                                                  time_left(deadline, RECOVERY_PROBE_TIMEOUT)):
                return False
            self.ready = self.alive()
            restored = self.ready
            if restored:
                if self.pty_echo != 'no-tty':
                    self.pty_echo = 'off'
                self.recovery_count += 1
                self.last_recovery = int(time.time())
                with self.attach_lock:
                    self.pending.clear()
                LOG.info('shell_recovery_succeeded count=%d', self.recovery_count)
            return restored
        except Exception as exc:
            LOG.warning('shell_recovery_error type=%s', type(exc).__name__)
            return False
        finally:
            self.recovering = False
            if not restored:
                self.ready = False
                self.needs_attach = self.alive()
                self.recovery_failures += 1
                LOG.warning('shell_recovery_unconfirmed; manual inspection required')

    def packet_exchange(self, command, response, timeout, framing, *, reply_timeout=None):
        if len(command.encode('ascii')) + 1 > transfer.FRAGMENT_LINE_BYTES:
            raise ValueError('control line exceeds PTY input budget')
        self.capture_start()
        deadline = time.monotonic() + timeout
        try:
            if self.trace_pty and self.ever_prepared:
                LOG.debug('pty_expected_frame framing=%s pattern=%s', framing, response.pattern)
            started = time.perf_counter()
            self.write_managed(command + '\r', framing, deadline)
            written = time.perf_counter()
            match = self.wait_for(lambda data: response.search(plain_command_output(data)),
                                  time_left(deadline, reply_timeout))
            LOG.debug('packet_reply framing=%s bytes=%d write_ms=%.1f reply_ms=%.1f',
                      framing, len(command) + 1, (written - started) * 1000,
                      (time.perf_counter() - written) * 1000)
            return match
        except Exception:
            self.trace_failure(framing)
            raise
        finally:
            self.capture_start(streaming=True)

    def stage_packet(self, command, timeout):
        self._staged_packet = None
        self.command_phase = 'staging'
        digest = hashlib.sha256(command.encode('utf-8')).hexdigest()
        fragments = list(packet_fragments(command))
        step_timeout = PTY_WRITE_TIMEOUT + PTY_REPLY_TIMEOUT
        deadline = time.monotonic() + (timeout if timeout is not None else DEFAULT_TIMEOUT)
        LOG.debug('packet_staging fragments=%d line_bytes=%d timeout=%s ack_timeout=%s',
                  len(fragments), transfer.FRAGMENT_LINE_BYTES, timeout, PTY_REPLY_TIMEOUT)
        for attempt in range(transfer.FRAGMENT_ATTEMPTS):
            nonce = secrets.token_hex(5)
            for index, fragment in enumerate(['""'] + fragments):
                suffix = nonce + str(index)
                marker = re.compile('@' + suffix + '!')
                prefix = '_rbd=' if index == 0 else '_rbd="$_rbd"'
                line = prefix + fragment + ";printf '\\n@%s!\\n' " + suffix
                try:
                    self.packet_exchange(line, marker, time_left(deadline, step_timeout), 'stage_ack',
                                         reply_timeout=PTY_REPLY_TIMEOUT)
                except TimeoutError as exc:
                    raise TimeoutError('PTY acknowledgement missing at fragment {}'.format(index)) from exc
            marker = re.compile('@' + nonce + r':([0-9a-f]{64})@')
            line = 'h=$(printf %b "$_rbd"|sha256sum);printf "\\n@%s:%s@\\n" ' + nonce + ' "${h%% *}"'
            try:
                match = self.packet_exchange(line, marker, time_left(deadline, step_timeout), 'stage_hash',
                                             reply_timeout=PTY_REPLY_TIMEOUT)
            except TimeoutError as exc:
                raise TimeoutError('PTY packet checksum response missing') from exc
            if match.group(1) == digest:
                self._staged_packet = command
                return
            LOG.warning('packet_hash_mismatch attempt=%d command_bytes=%d fragments=%d',
                        attempt + 1, len(command.encode('utf-8')), len(fragments))
        raise RuntimeError('PTY command packet SHA-256 mismatch')

    def recover_packet_input(self, deadline=None):
        # No user command has been dispatched. Interrupt any incomplete shell
        # input, then require a fresh acknowledgement before using the shell.
        self.recovering = True
        try:
            self.write_managed('\x03', 'stage_interrupt', deadline)
            nonce = secrets.token_hex(8)
            marker = re.compile('@' + nonce + '!')
            self.packet_exchange("( ! test -t 0 || stty -echo -echonl ) && printf '\\n@%s!\\n' " + nonce, marker,
                                 time_left(deadline, RECOVERY_PROBE_TIMEOUT), 'stage_recovery')
            self.ready = self.alive()
            if self.ready:
                self.recovery_count += 1
                self.last_recovery = int(time.time())
                LOG.info('packet_input_recovered')
            return self.ready
        except Exception as exc:
            self.recovery_failures += 1
            LOG.warning('packet_input_recovery_failed type=%s', type(exc).__name__)
            return False
        finally:
            self.recovering = False

    def _execute_locked(self, command, timeout, *, packed=False, input_lines=None, reuse_packet=False,
                        input_offset=None, cleanup=False):
        if not self.ready or not self.alive():
            raise RuntimeError('SSH is disconnected or shell has not been prepared')
        token = secrets.token_hex(16)
        begin = '__REMOTE_BRIDGE_BEGIN_' + token + '__'
        end = '__REMOTE_BRIDGE_END_' + token + '_'
        if packed:
            token = token[:16]
            begin, end = '@' + token + '@', '@' + token + ':'
            wrapped = packed_command(token, with_input=input_lines is not None)
        else:
            wrapped = wrap_command(command, token)
        self.capture_start(streaming=True)
        self.command_active = True
        self.command_started = time.monotonic()
        self.command_phase = 'writing'
        self.begin_seen = self.end_seen = False
        self.command_input_bytes = len(wrapped.encode('utf-8'))
        self.command_timeout = timeout
        deadline = self.command_started + timeout if timeout else None
        dispatched = False
        try:
            if packed and (not reuse_packet or self._staged_packet != command):
                LOG.info('command_stage_started protocol=printf_b')
                self.stage_packet(command, time_left(deadline))
                LOG.info('command_stage_verified elapsed=%.3f', time.monotonic() - self.command_started)
                self.command_phase = 'writing'
            LOG.info('command_write_started bytes=%d timeout=%s', self.command_input_bytes, timeout)
            if self.trace_pty and self.ever_prepared:
                LOG.debug('pty_expected_frame framing=command begin=%s end=%s', begin, end)
            written = self.write_managed(wrapped, 'packed_command' if packed else 'command', deadline)
            dispatched = True
            LOG.info('command_write_returned units=%s', written if isinstance(written, int) else 'unknown')
            if input_lines is not None:
                # Interactive readline can consume typeahead before the
                # subshell reads stdin. Wait until the wrapper starts.
                self.command_phase = 'waiting_input_prompt'
                self.wait_for(lambda text: True if begin in plain_command_output(text) else None,
                              time_left(deadline, PTY_REPLY_TIMEOUT))
                self.command_phase = 'writing_input'
                self.write_data(input_lines, input_offset, deadline)
            return self.wait_for_command(begin, end, time_left(deadline))
        except Exception as exc:
            self.trace_failure(self.command_phase)
            self.ready = False
            self._staged_packet = None
            staging = packed and self.command_phase == 'staging'
            self.last_command_phase = self.command_phase
            LOG.warning('command_failed_phase phase=%s begin=%s end=%s',
                        self.command_phase, self.begin_seen, self.end_seen)
            LOG.warning('command_wait_failed type=%s timeout=%s ssh_alive=%s bytes=%d',
                        type(exc).__name__, timeout, self.alive(), self.pty_bytes)
            recovery_deadline = time.monotonic() + CLEANUP_RECOVERY_TIMEOUT if cleanup else None
            if isinstance(exc, MissingStartMarker):
                self.ready = self.alive()
                recovered = self.ready
                LOG.warning('command_start_marker_missing exit_marker_seen=true')
            elif staging and self.alive():
                recovered = self.recover_packet_input(recovery_deadline)
            else:
                recovered = self._recover_locked(end, recovery_deadline) if dispatched and self.alive() else False
            self.needs_attach = not recovered and self.alive()
            reason = ('remote command timed out' if isinstance(exc, TimeoutError) else
                      str(exc) if isinstance(exc, MissingStartMarker) else 'remote command failed')
            if staging:
                reason += ': ' + str(exc)
            detail = ('shell recovered; command was not retried' if recovered else
                      'shell state unconfirmed; attach to inspect' if self.alive() else
                      'SSH disconnected; start again and complete authentication')
            raise CommandFailure(reason + '; ' + detail,
                                 rc=124 if isinstance(exc, TimeoutError) else 255,
                                 recovered=recovered, output=getattr(exc, 'output', '')) from exc
        finally:
            self.capture_stop()
            self.command_active = False
            self.command_phase = 'idle' if self.ready else 'unconfirmed'
            LOG.info('command_finished ready=%s elapsed=%.3f',
                     self.ready, time.monotonic() - self.command_started)
            self.last_activity = time.monotonic()

    def execute(self, command, timeout):
        if self.read_only:
            # Enforce in the daemon, before touching the PTY or changing ready.
            command = compile_read_only(command)
        # Following requests wait here for bounded recovery, then recheck ready.
        with self.exec_lock:
            if transfer.needs_script(command):
                if not self.raw_pty_reader:
                    raise RuntimeError('this command requires the incremental PTY reader')
                return self._execute_locked(command, timeout, packed=True)
            return self._execute_locked(command, timeout)

    def keepalive_once(self):
        if self.keepalive <= 0 or not self.ready or not self.alive():
            return False
        if time.monotonic() - self.last_activity < self.keepalive:
            return False
        if not self.exec_lock.acquire(blocking=False):
            return False
        try:
            # Recheck after taking the command lock.
            with self.attach_lock:
                attached = self.attach_socket is not None
            if (attached or not self.ready or
                    time.monotonic() - self.last_activity < self.keepalive):
                return False
            try:
                rc, _ = self._execute_locked(':', 10)
                if rc != 0:
                    # A valid completion marker still proves a usable shell.
                    self.keepalive_failures += 1
                    LOG.warning('keepalive_nonzero rc=%d; shell remains ready', rc)
                    return False
                self.keepalive_count += 1
                self.last_keepalive = int(time.time())
                LOG.info('keepalive_ok count=%d', self.keepalive_count)
                return True
            except Exception as exc:
                self.keepalive_failures += 1
                if not isinstance(exc, CommandFailure) or not exc.recovered:
                    self.ready = False
                    self.needs_attach = self.alive()
                LOG.warning('keepalive_failed type=%s recovered=%s',
                            type(exc).__name__, isinstance(exc, CommandFailure) and exc.recovered)
                return False
        finally:
            self.exec_lock.release()

    def _keepalive_loop(self):
        while not self.stop_event.wait(1):
            if not self.alive():
                break
            self.keepalive_once()

    def close(self):
        self.ready = False
        self.running = False
        self.stop_event.set()
        with self.capture_lock:
            self.capture_lock.notify_all()
        if self._write_queue is not None:
            with contextlib.suppress(queue.Full):
                self._write_queue.put_nowait(None)
        if self.proc is not None:
            with contextlib.suppress(Exception):
                # Stop is explicit. Do not send 'exit' into an unknown foreground app.
                self.proc.terminate(force=True)


class BridgeServer:
    def __init__(self, host, token, keepalive, read_only=False, pty_reader=DEFAULT_PTY_READER, slot=None,
                 git_bash=None, trace_pty=False):
        self.host, self.token = host, token
        self.slot = slot
        self.session = SSHSession(host, keepalive, read_only=read_only, pty_reader=pty_reader,
                                  git_bash=git_bash, trace_pty=trace_pty)
        self.stop_event = threading.Event()
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(10)
        self.server.settimeout(1)

    def snapshot(self):
        s = self.session
        alive = s.alive()
        state = ('disconnected' if not alive else 'recovering' if s.recovering else
                 'busy' if s.command_active or s.file_operation else 'ready' if s.ready else
                 'manual_required' if s.needs_attach else 'awaiting_login')
        return dict(host=self.host, slot=self.slot, pid=os.getpid(), ready=s.ready, state=state,
                    version=VERSION, recovering=s.recovering,
                    read_only=s.read_only,
                    file_operation=s.file_operation,
                    file_operation_timeout=s.file_operation_timeout,
                    last_file_operation=s.last_file_operation,
                    command_phase=s.command_phase, begin_seen=s.begin_seen, end_seen=s.end_seen,
                    command_elapsed=(round(time.monotonic() - s.command_started, 3)
                                     if s.command_active and s.command_started is not None else None),
                    command_input_bytes=s.command_input_bytes, capture_queue_bytes=s.capture_size,
                    command_timeout=s.command_timeout, pty_reader=s.pty_reader,
                    pty_echo=s.pty_echo, trace_pty=s.trace_pty, pty_write_stalled=s.write_stalled,
                    ssh_client=s.ssh_client, git_bash=str(s.git_bash) if s.git_bash else None,
                    last_command_failure_phase=s.last_command_phase,
                    last_output_age=(round(time.monotonic() - s.last_pty_output, 3)
                                     if s.last_pty_output is not None else None),
                    pty_bytes=s.pty_bytes, decode_replacements=s.decode_replacements,
                    reader_error=s.reader_error, incremental_pty_reader=s.raw_pty_reader,
                    pywinpty_version=s.pywinpty_version,
                    recovery_count=s.recovery_count, recovery_failures=s.recovery_failures,
                    last_recovery=s.last_recovery, needs_attach=s.needs_attach,
                    ssh_alive=s.alive(), keepalive_seconds=s.keepalive,
                    keepalive_count=s.keepalive_count, last_keepalive=s.last_keepalive,
                    keepalive_failures=s.keepalive_failures)

    def run(self):
        try:
            self.session.start()
            save_state(self.host, dict(self.snapshot(), token=self.token,
                                      port=self.server.getsockname()[1]), self.slot)
            while not self.stop_event.is_set() and self.session.alive():
                try:
                    conn, _ = self.server.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self.handle, args=(conn,), daemon=True).start()
        finally:
            self.server.close()
            self.session.close()
            remove_owned_state(self.host, self.token, self.slot)

    def handle(self, conn):
        attached = False
        with conn:
            try:
                conn.settimeout(10)
                req = json.loads(recv_line(conn))
                supplied = req.get('token')
                if not isinstance(supplied, str) or not secrets.compare_digest(supplied, self.token):
                    send_json(conn, dict(ok=False, error='authentication failed'))
                    return
                op = req.get('op')
                if op == 'ping':
                    send_json(conn, dict(ok=True, **self.snapshot()))
                elif op == 'attach':
                    self.session.check_attach_policy()
                    conn.settimeout(None)
                    attached = True
                    self.session.attach(conn)
                elif op == 'prepare':
                    self.session.prepare()
                    send_json(conn, dict(ok=True))
                elif op == 'exec':
                    command = req.get('command')
                    timeout = int(req.get('timeout', DEFAULT_TIMEOUT))
                    if not isinstance(command, str) or not command or timeout < 0:
                        raise RuntimeError('invalid command or timeout')
                    conn.settimeout(120)
                    rc, output = self.session.execute(command, timeout)
                    send_json(conn, dict(ok=True, rc=rc, output=output))
                elif op in FILE_TRANSFER_OPS or op in ('exec_argv', 'exec_script'):
                    self.handle_file_operation(conn, op, req)
                elif op == 'stop':
                    send_json(conn, dict(ok=True))
                    self.stop_event.set()
                else:
                    raise RuntimeError('unknown operation')
            except Exception as exc:
                LOG.warning('request_failed type=%s', type(exc).__name__)
                if not attached:
                    with contextlib.suppress(Exception):
                        send_json(conn, dict(ok=False, rc=getattr(exc, 'rc', 255), error=str(exc),
                                             output=getattr(exc, 'output', ''),
                                             shell_recovered=getattr(exc, 'recovered', False),
                                             needs_attach=self.session.needs_attach))

    def handle_file_operation(self, conn, op, req):
        session = self.session
        fast = op in ('put_fast', 'get_fast') or (
            op in ('put', 'get') and req.get('prefer_fast') is True)
        if op == 'transfer':
            op = req.get('direction')
            if op not in ('put', 'get'):
                raise ValueError('invalid transfer direction')
        elif op in ('put_fast', 'get_fast'):
            op = op[:-5]
        if session.read_only and op != 'get':
            raise PolicyDenied('read-only policy: operation requires writing remote temporary files')
        if not session.raw_pty_reader:
            raise RuntimeError('this operation requires an active incremental PTY reader; '
                               'restart the session with --pty-reader incremental and check '
                               'status for incremental_pty_reader=true')
        timeout = req.get('timeout', DEFAULT_TIMEOUT)
        if type(timeout) is not int or timeout < 0:
            raise ValueError('invalid timeout')
        if op in ('put', 'get'):
            path = transfer.remote_path(req.get('remote'))
        else:
            command = transfer.parse_argv(req.get('argv')) if op == 'exec_argv' else req.get('command')
            if not isinstance(command, str) or not command or '\0' in command:
                raise ValueError('invalid remote command')
            command.encode('utf-8')
        conn.settimeout(transfer.TRANSFER_IDLE_TIMEOUT)
        step_timeout = min(timeout or transfer.DOWNLOAD_STEP_TIMEOUT, transfer.DOWNLOAD_STEP_TIMEOUT)
        files = transfer.RemoteFiles(session._execute_locked, timeout, download_timeout=step_timeout,
                                     trace_failure=session.trace_failure)
        send = lambda frame: send_json(conn, frame)
        with session.exec_lock, conn.makefile('rb') as reader:
            session.file_operation = op
            session.file_operation_timeout = timeout
            LOG.info('file_operation_started op=%s timeout=%s', op, timeout)
            terminal = dict(op=op, state='failed', rc=255)
            if op in ('put', 'get'):
                terminal.update(transport='fast' if fast else 'auto', fallback=False)
            try:
                if op in ('put', 'get'):
                    journal = None
                    if op == 'put':
                        key = hashlib.sha256(path.encode('utf-8')).hexdigest()
                        journal = session_dir(self.slot) / 'upload-recovery' / host_key(self.host) / key
                    result = files.transfer(op, req, reader, send, journal=journal)
                    terminal.update(retries=result['retries'], fallback=result['retries'] > 0)
                else:
                    encoding = req.get('encoding', 'utf-8') if op == 'exec_argv' else 'utf-8'
                    if encoding not in ('utf-8', 'gbk', 'gb18030'):
                        raise ValueError('unsupported argv encoding')
                    result = files.exec_bytes(command, send, encoding)
                rc = result.get('rc', 0)
                terminal.update(state='succeeded' if rc == 0 else 'failed', rc=rc)
                send(dict(ok=True, done=True, **result))
            except Exception as exc:
                terminal.update(state='failed', rc=getattr(exc, 'rc', 255),
                                phase=session.last_command_phase,
                                error_type=type(exc).__name__)
                raise
            finally:
                LOG.info('file_operation_finished op=%s state=%s rc=%s phase=%s',
                         op, terminal['state'], terminal['rc'], terminal.get('phase'))
                session.last_file_operation = terminal
                session.file_operation_timeout = None
                session.file_operation = None


@contextlib.contextmanager
def terminal_output():
    """Render VT output instead of stripping cursor controls; input is unchanged."""
    restore = None
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.GetStdHandle.argtypes = [wintypes.DWORD]
        kernel.GetStdHandle.restype = wintypes.HANDLE
        kernel.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        handle = kernel.GetStdHandle(-11 & 0xffffffff)
        mode = wintypes.DWORD()
        if kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            if kernel.SetConsoleMode(handle, mode.value | 0x0004):
                restore = lambda: kernel.SetConsoleMode(handle, mode.value)
    try:
        yield
    finally:
        if restore:
            restore()


def interactive_attach(host, slot=None):
    import msvcrt
    state = read_state(host, slot)
    if not state:
        raise RuntimeError('bridge state not found')
    sock = socket.create_connection(('127.0.0.1', state['port']), timeout=5)
    finished = threading.Event()
    detached = False
    thread = None

    def output_thread():
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        try:
            while not finished.is_set():
                data = sock.recv(4096)
                if not data:
                    break
                sys.stdout.write(decoder.decode(data))
                sys.stdout.flush()
        except (OSError, UnicodeError):
            pass
        finally:
            finished.set()

    try:
        send_json(sock, dict(token=state['token'], op='attach'))
        response = recv_line(sock)
        if response != 'OK':
            try:
                error = json.loads(response).get('error', 'failed to attach bridge')
            except (ValueError, AttributeError):
                error = 'failed to attach bridge'
            raise RuntimeError(error)
        sock.settimeout(None)
        print('Complete Password / 2nd Password normally.')
        print('Only after the remote shell appears, press Ctrl+] to detach.\n', flush=True)
        with terminal_output():
            thread = threading.Thread(target=output_thread, daemon=True)
            thread.start()
            while not finished.is_set():
                if not msvcrt.kbhit():
                    finished.wait(0.02)
                    continue
                ch = msvcrt.getwch()
                if ch == '\x1d':
                    detached = True
                    break
                if ch in ('\x00', '\xe0'):
                    msvcrt.getwch()
                    continue
                # Same keyboard-to-PTY transport as the user's working script.
                sock.sendall(ch.encode('utf-8', errors='replace'))
    finally:
        finished.set()
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()
        if thread:
            thread.join(timeout=1)
        print('\n[detached]' if detached else '\n[connection closed]')
    return detached


def git_ssh_client(bash):
    if bash is None:
        return None
    bash = Path(bash).resolve()
    if bash.name.lower() != 'bash.exe' or not bash.is_file():
        raise ValueError('--git-bash must point to the existing Git usr/bin/bash.exe')
    client = bash.with_name('ssh.exe')
    if not client.is_file():
        raise ValueError('Git ssh.exe was not found beside bash.exe')
    return str(client)


def read_git_bash_default():
    path = BASE_DIR / 'config.json'
    try:
        config = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None
    except ValueError as exc:
        raise ValueError('invalid config.json; run remote-bridge config --git-bash with the Git Bash path') from exc
    if not isinstance(config, dict):
        raise ValueError('invalid config.json; run remote-bridge config --git-bash with the Git Bash path')
    bash = config.get('git_bash')
    if bash is not None and (not isinstance(bash, str) or not Path(bash).is_absolute()):
        raise ValueError('invalid git_bash setting; run remote-bridge config --git-bash with the Git Bash path')
    return bash


def configure_defaults(args):
    path = BASE_DIR / 'config.json'
    if args.git_bash is not None:
        bash = str(args.git_bash.resolve())
        git_ssh_client(bash)
        write_json(path, {'git_bash': bash})
    elif args.clear_git_bash:
        bash = None
        write_json(path, {'git_bash': None})
    else:
        bash = read_git_bash_default()
    print(json.dumps({'git_bash': bash}, ensure_ascii=False, indent=2))
    return 0


def daemon_command(host, token, keepalive, debug, read_only=False, pty_reader=DEFAULT_PTY_READER, slot=None,
                   git_bash=None, trace_pty=False):
    cmd = [sys.executable]
    if not getattr(sys, 'frozen', False):
        cmd.append(str(Path(__file__).resolve()))
    cmd.extend(['_serve', host, token, '--keepalive', str(keepalive)])
    cmd.extend(['--pty-reader', pty_reader])
    if git_bash is not None:
        cmd.extend(['--git-bash', str(Path(git_bash).resolve())])
    if slot is not None:
        cmd.extend(['--slot', slot])
    if debug:
        cmd.append('--debug')
    if trace_pty:
        cmd.append('--trace-pty')
    if read_only:
        cmd.append('--read-only')
    env = os.environ.copy()
    if getattr(sys, 'frozen', False):
        # Keep detached frozen children independent of the foreground process.
        env['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
    return cmd, env


def start_bridge(args):
    host, slot = args.host, args.slot
    label = session_label(host, slot)
    client = git_ssh_client(args.git_bash)
    current = ping(host, slot)
    if current and current.get('ssh_alive'):
        if args.trace_pty and not current.get('trace_pty'):
            raise RuntimeError('stop and restart this session to enable PTY tracing')
        if current.get('pty_reader', 'incremental') != args.pty_reader:
            raise RuntimeError('existing bridge uses a different PTY reader; stop it before changing --pty-reader')
        if client is not None and os.path.normcase(current.get('ssh_client') or '') != os.path.normcase(client):
            raise RuntimeError('existing bridge uses another SSH client; start a new slot or stop the existing one')
        if args.read_only and not current.get('read_only', False):
            raise RuntimeError('existing bridge is unrestricted; stop it, then start with --read-only')
        if current.get('state') in ('busy', 'recovering'):
            print(label + ' is ' + current['state'] + '; wait and check status again.')
            return 0
        if current.get('ready'):
            print(label + ' is already connected.')
            return 0
        print('Existing session is not ready; attaching for manual authentication.')
    else:
        bash = args.git_bash
        if bash is None:
            bash = read_git_bash_default()
            git_ssh_client(bash)
        token = secrets.token_hex(32)
        cmd, env = daemon_command(host, token, args.keepalive, args.debug, args.read_only,
                                  args.pty_reader, slot=slot, git_bash=bash, trace_pty=args.trace_pty)
        # Separate startup diagnostics from the rotating event log.
        directory = session_dir(slot)
        directory.mkdir(parents=True, exist_ok=True)
        startup = directory / (host_key(host) + '.startup.log')
        with open(startup, 'ab') as output:
            child = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                                     stdout=output, stderr=output, close_fds=True,
                                     creationflags=(subprocess.DETACHED_PROCESS |
                                                    subprocess.CREATE_NEW_PROCESS_GROUP))
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            state = read_state(host, slot)
            if state and state.get('token') == token and ping(host, slot):
                break
            if child.poll() is not None:
                raise RuntimeError('background process exited; see ' + str(startup))
            time.sleep(0.1)
        else:
            raise RuntimeError('bridge startup timed out; see ' + str(startup))
    if args.debug or args.trace_pty:
        print('Debug events: ' + str(log_path(host, slot)))
    return attach_and_prepare(host, slot)


def attach_and_prepare(host, slot=None):
    if not interactive_attach(host, slot):
        return 255
    print('Preparing remote shell...')
    result = request(host, 'prepare', slot=slot)
    if not result.get('ok'):
        raise RuntimeError('prepare failed: ' + result.get('error', '') +
                           '; login must reach the remote shell before Ctrl+]')
    print(session_label(host, slot) + ' connected. Background keepalive is active if configured.')
    return 0


def nonnegative(value):
    result = int(value)
    if result < 0:
        raise argparse.ArgumentTypeError('must be >= 0')
    return result


def stop_session(host, slot, state):
    token = state.get('token')
    try:
        result = request(host, 'stop', slot=slot, state=state)
        if not isinstance(result, dict) or result.get('ok') is not True:
            error = result.get('error') if isinstance(result, dict) else None
            raise RuntimeError(error or 'stop failed')
    except (OSError, ValueError, RuntimeError):
        current = read_state(host, slot)
        if not current or current.get('token') != token:
            return
        raise
    for _ in range(50):
        current = read_state(host, slot)
        if not current or current.get('token') != token:
            return
        time.sleep(0.1)
    raise RuntimeError('stop requested, but shutdown has not completed')


def stop_all_sessions():
    targets = list(session_states())
    if not targets:
        print('No bridges.')
        return 0
    failures = 0
    with ThreadPoolExecutor(max_workers=8) as workers:
        jobs = [(session_label(host, slot), workers.submit(stop_session, host, slot, state))
                for host, slot, state in targets]
        for label, job in jobs:
            try:
                job.result()
            except (OSError, ValueError, RuntimeError) as exc:
                print('{}: stop failed ({})'.format(label, exc), file=sys.stderr)
                failures += 1
            else:
                print(label + ': stopped')
    return 1 if failures else 0


def build_parser():
    parser = argparse.ArgumentParser(description='Python persistent SSH bridge for Windows')
    parser.add_argument('--version', action='version', version='remote-bridge-python ' + VERSION)
    sub = parser.add_subparsers(dest='op', required=True)
    session_options = argparse.ArgumentParser(add_help=False)
    session_options.add_argument('--slot', type=slot_name,
                                 help='select a named session; omit for the default session')
    for name in ('start', '_serve'):
        p = sub.add_parser(name, parents=[session_options])
        p.add_argument('host')
        if name == '_serve':
            p.add_argument('token')
        p.add_argument('--keepalive', type=nonnegative, default=60,
                       help='idle shell heartbeat interval, seconds; 0 disables')
        p.add_argument('--debug', action='store_true')
        p.add_argument('--trace-pty', action='store_true',
                       help='log bounded PTY diagnostic samples after login')
        p.add_argument('--pty-reader', choices=('legacy', 'incremental'), default=DEFAULT_PTY_READER,
                       help='incremental (default): file operations and commands; legacy: basic terminal and commands')
        p.add_argument('--git-bash', type=Path,
                       help='override the configured Git Bash path for this session')
        p.add_argument('--read-only', action='store_true',
                       help='allow only approved query commands; reject remote writes and scripts')
    for name in ('attach', 'status', 'logs'):
        sub.add_parser(name, parents=[session_options]).add_argument('host')
    stop = sub.add_parser('stop', parents=[session_options], help='stop one bridge or all bridges')
    stop_target = stop.add_mutually_exclusive_group(required=True)
    stop_target.add_argument('host', nargs='?')
    stop_target.add_argument('--all', action='store_true', dest='all_sessions',
                             help='stop all default and named bridge sessions for this user')
    sub.add_parser('list')
    doctor = sub.add_parser('doctor')
    doctor.add_argument('--require-fast-pty', action='store_true',
                        help='require pywinpty ' + FAST_PYWINPTY_VERSION)
    doctor.add_argument('--pty-benchmark', action='store_true',
                        help='measure and verify a local 2 MiB PTY read without SSH')
    doctor.add_argument('--pty-write-benchmark', action='store_true',
                        help='verify short local PTY writes and time native writes and replies separately')
    sub.add_parser('_pty_write_probe', help=argparse.SUPPRESS).add_argument('token')
    config = sub.add_parser('config', help='set or show defaults for this Windows user')
    path_options = config.add_mutually_exclusive_group()
    path_options.add_argument('--git-bash', type=Path,
                              help='save the Git Bash path as the default for new Windows PTY sessions')
    path_options.add_argument('--clear-git-bash', action='store_true',
                              help='clear the Git Bash default and use SSH from PATH')
    p = sub.add_parser('exec', parents=[session_options])
    # Options go BEFORE the host: exec -t 120 host "command".
    p.add_argument('-t', '--timeout', type=nonnegative, default=DEFAULT_TIMEOUT)
    command_source = p.add_mutually_exclusive_group()
    command_source.add_argument('--argv', action='store_true', help='execute a JSON string array')
    command_source.add_argument('--argv-file', type=Path, help='read a UTF-8 JSON argv array from a local file')
    command_source.add_argument('--raw-file', type=Path, help='read a UTF-8 shell script from a local file')
    p.add_argument('--terminal', action='store_true',
                   help='use terminal text output for --argv, --argv-file or --raw-file')
    p.add_argument('--argv-encoding', choices=('utf-8', 'gbk', 'gb18030'), default=None,
                   help='remote byte encoding for --argv (default: UTF-8)')
    p.add_argument('host')
    p.add_argument('command', nargs=argparse.REMAINDER)
    for op in ('cp', 'put', 'get'):
        p = sub.add_parser(op, parents=[session_options])
        p.add_argument('-t', '--timeout', type=nonnegative, default=DEFAULT_TIMEOUT,
                       help='timeout per PTY step in seconds')
        if op == 'cp':
            p.add_argument('src', metavar='SRC', help='local path or HOST:/path, SLOT:/path, HOST#SLOT:/path')
            p.add_argument('dst', metavar='DST', help='destination, with exactly one remote endpoint')
        else:
            p.add_argument('--transport', choices=('pty', 'fast'),
                           help='legacy selector; both modes adapt automatically on daemons >=1.9.5')
            p.add_argument('host')
            p.add_argument('local' if op == 'put' else 'remote')
            p.add_argument('remote' if op == 'put' else 'local')
        if op != 'get':
            p.add_argument('--backup', action='store_true')
            p.add_argument('--clear-pyc', action='store_true')
            p.add_argument('--force-lf', action='store_true')
            p.add_argument('--mode', default='0644' if op == 'put' else None,
                           help='remote upload permissions (default 0644)')
    return parser


def parse_cli(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.op == 'stop' and args.all_sessions and args.slot is not None:
        parser.error('stop --all cannot be combined with --slot')
    if args.op != 'exec':
        return args
    # REMAINDER deliberately preserves ordinary shell arguments. File input
    # has no positional command, so allow its timeout after the host as well.
    if args.argv_file is not None or args.raw_file is not None:
        tail = argparse.ArgumentParser(add_help=False)
        tail.add_argument('-t', '--timeout', type=nonnegative, default=args.timeout)
        args.timeout = tail.parse_args(args.command).timeout
        args.command = []
    elif args.argv and args.command and args.command[0] != '--':
        # argv has exactly one JSON payload. Options after it cannot be part
        # of the payload, so parse them locally instead of ignoring them.
        tail = argparse.ArgumentParser(add_help=False)
        tail.add_argument('-t', '--timeout', type=nonnegative, default=args.timeout)
        args.timeout = tail.parse_args(args.command[1:]).timeout
        args.command = args.command[:1]
    return args


def transfer_file(args):
    if args.op == 'cp':
        left, right = copy_endpoint(args.src), copy_endpoint(args.dst)
        if (left is None) == (right is None):
            raise ValueError('cp requires one local path and one remote endpoint (HOST:/path or SLOT:/path)')
        direction = 'put' if left is None else 'get'
        selector, path_slot, remote = left or right
        if path_slot is not None and args.slot is not None and path_slot != args.slot:
            raise ValueError('the remote endpoint slot conflicts with --slot')
        host, slot = copy_session(selector, path_slot or args.slot)
        local = args.src if left is None else args.dst
        if direction == 'get' and any((args.mode is not None, args.backup, args.clear_pyc, args.force_lf)):
            raise ValueError('--mode, --backup, --clear-pyc and --force-lf apply only to uploads')
        operation = 'transfer'
        options = dict(remote=remote, direction=direction)
    else:
        direction, host, slot = args.op, args.host, args.slot
        local = args.local
        operation = direction + '_fast' if args.transport == 'fast' else direction
        options = dict(remote=args.remote, prefer_fast=args.transport is None)
    if direction == 'put':
        if not Path(local).is_file():
            raise ValueError('local source is not a regular file')
        options.update(mode=args.mode if args.mode is not None else '0644',
                       backup=args.backup, clear_pyc=args.clear_pyc,
                       max_upload_block=transfer.FAST_UPLOAD_BLOCK, upload_progress=True)
    else:
        options['download_progress'] = True
    try:
        with stream_request(host, operation, args.timeout, slot=slot, **options) as (reader, send):
            if direction == 'put':
                result = transfer.upload_local(local, reader, send, args.force_lf)
            else:
                result = transfer.download_local(local, reader)
    except transfer.RemoteError as exc:
        if args.op == 'cp' and str(exc) == 'unknown operation':
            raise RuntimeError('the running bridge daemon does not support cp; restart it with version 1.9.5 or newer') from exc
        raise
    print('{}: {} bytes, MD5 {}'.format(args.op, result['size'], result['md5']))
    if result.get('sha256'):
        print('SHA-256 {}'.format(result['sha256']))
    return 0


def main():
    args = parse_cli()
    if os.name != 'nt':
        print('This program requires Windows.', file=sys.stderr)
        return 2
    if hasattr(sys.stdout, 'reconfigure') and not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    if args.op == '_pty_write_probe':
        return pty_write_probe(args.token)
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        if args.op == 'config':
            return configure_defaults(args)
        if args.op == 'doctor':
            import winpty
            installed = pywinpty_version()
            print('pywinpty: {}; bundled: {}'.format(installed, bool(getattr(sys, 'frozen', False))))
            print('Module: {}'.format(winpty.__file__))
            compatible = configure_pty_forwarder(winpty.PtyProcess)
            print('Incremental PTY adapter: {}'.format('available' if compatible else 'unsupported'))
            if args.require_fast_pty and installed != FAST_PYWINPTY_VERSION:
                print('Fast PTY build requires pywinpty ' + FAST_PYWINPTY_VERSION, file=sys.stderr)
                return 1
            if not compatible:
                return 1
            if args.pty_benchmark:
                benchmark_pty(winpty.PtyProcess)
            if args.pty_write_benchmark:
                benchmark_pty_write(winpty.PtyProcess)
            return 0
        if args.op == '_serve':
            with claim_session(args.host, args.slot):
                if ping(args.host, args.slot):
                    raise RuntimeError('a daemon is already running for ' + session_label(args.host, args.slot))
                configure_log(args.host, args.debug or args.trace_pty, args.slot)
                LOG.info('bridge_started pid=%d slot=%s', os.getpid(), args.slot)
                BridgeServer(args.host, args.token, args.keepalive, read_only=args.read_only,
                             pty_reader=args.pty_reader, slot=args.slot, git_bash=args.git_bash,
                             trace_pty=args.trace_pty).run()
            return 0
        if args.op == 'start':
            return start_bridge(args)
        if args.op == 'attach':
            return attach_and_prepare(args.host, args.slot)
        if args.op == 'exec':
            parts = args.command
            if parts and parts[0] == '--':
                parts = parts[1:]
            if args.argv_file is not None:
                argv = json.loads(args.argv_file.read_text(encoding='utf-8-sig'))
            elif args.argv:
                if len(parts) != 1:
                    raise ValueError('exec --argv expects one JSON array argument')
                argv = json.loads(sys.stdin.buffer.read().decode('utf-8-sig') if parts[0] == '-' else parts[0])
            if args.argv or args.argv_file is not None:
                command = transfer.parse_argv(argv)
                if not args.terminal:
                    with stream_request(args.host, 'exec_argv', args.timeout, slot=args.slot,
                                        argv=argv, encoding=args.argv_encoding or 'utf-8') as (reader, _):
                        return transfer.exec_local(reader)
                if args.argv_encoding not in (None, 'utf-8'):
                    raise ValueError('--terminal uses UTF-8 output')
            else:
                if args.argv_encoding is not None:
                    raise ValueError('--argv-encoding requires --argv')
                command = (args.raw_file.read_text(encoding='utf-8-sig') if args.raw_file is not None
                           else ' '.join(parts))
            if not command:
                raise RuntimeError('command required')
            if args.raw_file is not None and not args.terminal:
                with stream_request(args.host, 'exec_script', args.timeout, slot=args.slot,
                                    command=command) as (reader, _):
                    return transfer.exec_local(reader)
            result = request(args.host, 'exec', slot=args.slot, command=command, timeout=args.timeout)
            if not result.get('ok'):
                if result.get('output'):
                    print(result['output'], flush=True)
                print(result.get('error', 'command failed'), file=sys.stderr)
                return int(result.get('rc', 255))
            if result.get('output'):
                # Existing background daemons may still return unfiltered VT.
                print(plain_command_output(result['output']))
            return int(result.get('rc', 0))
        if args.op in ('cp', 'put', 'get'):
            return transfer_file(args)
        if args.op == 'status':
            result = ping(args.host, args.slot)
            print(json.dumps(result or dict(ok=False, status='disconnected',
                                            host=args.host, slot=args.slot), indent=2))
            return 0 if result and result.get('ssh_alive') else 1
        if args.op == 'list':
            found = False
            for host, slot in list_sessions():
                found = True
                result = ping(host, slot)
                print('{}: {} ready={}'.format(session_label(host, slot),
                                               'connected' if result else 'disconnected',
                                               bool(result and result.get('ready'))))
            if not found:
                print('No bridges.')
            return 0
        if args.op == 'logs':
            path = log_path(args.host, args.slot)
            print(path.read_text(encoding='utf-8') if path.exists() else 'No log yet.')
            return 0
        if args.op == 'stop':
            if args.all_sessions:
                return stop_all_sessions()
            label = session_label(args.host, args.slot)
            state = read_state(args.host, args.slot)
            if not state:
                print(label + ': not running')
                return 1
            stop_session(args.host, args.slot, state)
            print(label + ': stopped')
            return 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return getattr(exc, 'rc', 255)
    return 0


if __name__ == '__main__':
    sys.exit(main())
