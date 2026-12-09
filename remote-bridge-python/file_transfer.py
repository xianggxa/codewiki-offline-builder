"""Binary transactions over the bridge's authenticated RPC and shell PTY."""
import base64
import binascii
import codecs
import contextlib
import gzip
import hashlib
import json
import logging
import socket
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import sys
import tempfile
import time

BLOCK = 768
FAST_UPLOAD_BLOCK = 32 * 1024
MIN_FAST_UPLOAD_BLOCK = 2048
FRAME_LIMIT = 64 * 1024
FRAGMENT_LINE_BYTES = 200
FRAGMENT_DATA_BYTES = 64
FRAGMENT_ATTEMPTS = 3
DOWNLOAD_BLOCK = 32 * 1024
MIN_DOWNLOAD_BLOCK = 8 * 1024
MAX_DOWNLOAD_BLOCK = 64 * 1024
DOWNLOAD_PROBE_AFTER = 8
DOWNLOAD_RETRIES = 8
UPLOAD_CHUNK = 160
UPLOAD_RETRIES = 3
RETRY_WINDOW_TIMEOUT = 45
REPAIR_TIMEOUT = 180
REPAIR_WINDOW = 8 * 1024 * 1024
REMOTE_BASE64 = '/usr/bin/base64'
DOWNLOAD_STEP_TIMEOUT = 180
TRANSFER_IDLE_TIMEOUT = 25
FILE_RPC_IDLE_TIMEOUT = 240
UPLOAD_BLOCK_TIMEOUT = 180
CLEANUP_TIMEOUT = 25
LOG = logging.getLogger('remote_bridge')
DIGEST = re.compile(r'[0-9a-f]{32}')
SHA256 = re.compile(r'[0-9a-f]{64}')

# Use POSIX awk under the C locale to emit bytes, including NUL, from plain hex.
# Short source lines also keep the quoted shell wrapper under the PTY line budget.
HEX_DECODER = """LC_ALL=C awk -v h=0123456789abcdef '
{
 if (length($0)%2) exit 1
 for (i=1;i<=length($0);i+=2) {
  a=index(h,substr($0,i,1))
  b=index(h,substr($0,i+1,1))
  if (!a || !b) exit 1
  printf "%c",(a-1)*16+b-1
 }
}'"""


def needs_script(command):
    return (not command.isascii() or
            len(command.encode('utf-8')) > FRAGMENT_LINE_BYTES or
            any(ord(char) < 32 or ord(char) == 127 for char in command))


class RemoteError(RuntimeError):
    def __init__(self, message, rc):
        super().__init__(message)
        self.rc = rc if type(rc) is int and 1 <= rc <= 255 else 255


def md5():
    try:
        return hashlib.md5(usedforsecurity=False)
    except TypeError:  # Python 3.8
        return hashlib.md5()


def remote_text_encoding(data):
    # A probe may end in the middle of a multibyte character.
    for encoding in ('utf-8', 'gb18030'):
        try:
            codecs.getincrementaldecoder(encoding)().decode(data, final=False)
            return encoding
        except UnicodeDecodeError:
            continue
    return 'utf-8'


def parse_argv(argv):
    if (not isinstance(argv, list) or not argv or
            any(not isinstance(arg, str) or '\0' in arg for arg in argv) or
            not argv[0] or argv[0].startswith('-')):
        raise ValueError('argv must be a nonempty JSON string array with a valid executable name')
    # command suppresses alias/function lookup and prevents a leading assignment
    # or shell reserved word from changing the meaning of the executable name.
    return 'command -- ' + shlex.join(argv)


def remote_path(value):
    if (not isinstance(value, str) or not value or value.endswith('/') or
            value.rsplit('/', 1)[-1] in ('.', '..') or
            any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError('remote path must name a file and contain no terminal controls')
    prefix = ''
    if value.startswith('~/'):
        prefix, value = '~/', value[2:]
    if not value.isascii():
        parts = re.findall(r'[\x00-\x7f]+|[^\x00-\x7f]+', value)
        def quote(part):
            if part.isascii():
                return shlex.quote(part)
            octal = ''.join('\\{:03o}'.format(byte) for byte in part.encode('utf-8'))
            return '"$(printf \'' + octal + '\')"'
        return prefix + ''.join(map(quote, parts))
    return prefix + shlex.quote(value)


def read_frame(reader):
    try:
        data = reader.readline(FRAME_LIMIT + 1)
    except (socket.timeout, ConnectionError) as exc:
        raise RemoteError('file operation stalled or daemon disconnected', 124) from exc
    if not data:
        raise RemoteError('daemon disconnected before reporting a file operation result', 255)
    if len(data) > FRAME_LIMIT or not data.endswith(b'\n'):
        raise RuntimeError('incomplete or oversized transfer frame')
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise RuntimeError('invalid transfer frame')
    if obj.get('ok') is False:
        raise RemoteError(obj.get('error', 'remote operation failed'), obj.get('rc'))
    return obj


def decode_block(frame, offset, max_block=BLOCK):
    if type(frame.get('offset')) is not int or frame['offset'] != offset:
        raise RuntimeError('transfer offset mismatch')
    try:
        data = base64.b64decode(frame['data'], validate=True)
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise RuntimeError('invalid base64 block') from exc
    if not 0 < len(data) <= max_block:
        raise RuntimeError('invalid transfer block size')
    return data


def block_frame(offset, data, stream=None):
    frame = dict(offset=offset, data=base64.b64encode(data).decode('ascii'))
    if stream is not None:
        frame['stream'] = stream
    return frame


def check_meta(size, digest):
    if type(size) is not int or size < 0 or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise RuntimeError('invalid file size or MD5')


def blocks(reader, force_lf=False, block_size=BLOCK):
    pending = b''
    while True:
        data = reader.read(block_size)
        if not data:
            if pending:
                yield pending
            return
        if force_lf:
            data = pending + data
            pending = b'\r' if data.endswith(b'\r') else b''
            if pending:
                data = data[:-1]
            data = data.replace(b'\r\n', b'\n')
        for i in range(0, len(data), block_size):
            yield data[i:i + block_size]


def progress_reporter(send, enabled):
    next_update = time.monotonic() + 5

    def report(offset):
        nonlocal next_update
        now = time.monotonic()
        if enabled and now >= next_update:
            send(dict(progress=True, offset=offset))
            next_update = now + 5

    return report


def retry_timeout(deadline, timeout):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RemoteError('file transfer recovery time budget exhausted', 124)
    return min(timeout or remaining, remaining)


class RemoteFiles:
    """Caller holds the session execution lock throughout a transaction."""
    def __init__(self, execute, timeout, download_timeout=None, trace_failure=None):
        self.execute, self.timeout = execute, timeout
        self.download_timeout = download_timeout
        self.trace_failure = trace_failure
        reply_id = secrets.token_hex(8)
        self.reply_begin = '~' + reply_id + '<'
        self.reply_end = '>' + reply_id + '~'

    def reply_command(self, fields, values):
        # Leave a newline before the frame so a stray PTY prefix is outside it.
        header = '\\n\\n' + self.reply_begin + fields
        return 'printf {} {}'.format(shlex.quote(header + self.reply_end + '\\n'), values)

    def reply_payload(self, output):
        if output.count(self.reply_begin) != 1 or output.count(self.reply_end) != 1:
            raise ValueError('missing or ambiguous PTY file reply frame')
        _, _, reply = output.partition(self.reply_begin)
        payload, end, _ = reply.partition(self.reply_end)
        if not end:
            raise ValueError('invalid PTY file reply frame order')
        return payload

    def reply_matches(self, output, fields):
        try:
            received = self.reply_payload(output).split()
        except ValueError as exc:
            LOG.warning('upload_reply_frame_invalid offset=%s reason=%s', fields[0], exc)
            if self.trace_failure:
                self.trace_failure('upload_ack', output)
            return False
        if received != fields:
            LOG.warning('upload_reply_fields_mismatch offset=%s received_fields=%d expected_fields=%d',
                        fields[0], len(received), len(fields))
            if self.trace_failure:
                self.trace_failure('upload_ack', output)
            return False
        return True

    def run(self, command, check=True, timeout=None):
        rc, output = self.execute(command, self.timeout if timeout is None else timeout, packed=True)
        if rc and check:
            raise RuntimeError('remote file step failed (exit {}): {}'.format(rc, output))
        return rc, output

    def cleanup(self, command, original_error):
        started = time.monotonic()
        try:
            rc, _ = self.execute(command, min(self.timeout or CLEANUP_TIMEOUT, CLEANUP_TIMEOUT),
                                 packed=True, cleanup=True)
            if rc:
                raise RuntimeError('remote cleanup exited with code {}'.format(rc))
            return True
        except Exception as exc:
            LOG.warning('file_cleanup_deferred type=%s', type(exc).__name__)
            if original_error is not None:
                # Preserve the original exit code and any partial output.
                original_error.args = (str(original_error) + '; remote temporary file cleanup failed: ' + str(exc),)
                return False
            raise RuntimeError('remote temporary file cleanup failed: ' + str(exc)) from exc
        finally:
            LOG.info('file_cleanup_finished elapsed_ms=%.1f', (time.monotonic() - started) * 1000)

    def sha256(self, path, timeout=None):
        reply = self.reply_command('%s', '"${h%% *}"')
        _, output = self.run('h=$(sha256sum < ' + path + ') && ' + reply, timeout=timeout)
        digest = self.reply_payload(output)
        if not SHA256.fullmatch(digest):
            raise RuntimeError('invalid remote SHA-256 result')
        return digest

    def append(self, path, offset, data):
        encoded = '\n'.join(data[i:i + FRAGMENT_DATA_BYTES].hex()
                            for i in range(0, len(data), FRAGMENT_DATA_BYTES))
        end = offset + len(data)
        expected = hashlib.sha256(data).hexdigest()
        reply = self.reply_command('%s %s', '{} "${{h%% *}}"'.format(offset))
        command = ('p={path}\n'
                   '[ "$(wc -c < "$p")" -eq {offset} ] || exit 71\n'
                   '{decoder} >> "$p" <<\'RB_HEX\' || exit 72\n'
                   '{encoded}\nRB_HEX\n'
                   '[ "$(wc -c < "$p")" -eq {end} ] || exit 72\n'
                   'h=$(dd if="$p" bs=1 skip={offset} count={count} status=none | sha256sum)\n'
                   '{reply}').format(
                       path=path, offset=offset, decoder=HEX_DECODER, encoded=encoded,
                       end=end, count=len(data), reply=reply)
        rollback = ('p={path}\n'
                    'n=$(wc -c < "$p") && [ "$n" -ge {offset} ] && [ "$n" -le {end} ] &&\n'
                    'truncate -s {offset} -- "$p"').format(
                        path=path, offset=offset, end=end)
        timeout = min(self.timeout or UPLOAD_BLOCK_TIMEOUT, UPLOAD_BLOCK_TIMEOUT)
        for attempt in range(FRAGMENT_ATTEMPTS):
            # A transport timeout raises immediately. Retry only after a
            # verified shell response and a guarded rollback of the scratch file.
            started = time.monotonic()
            try:
                rc, output = self.run(command, check=False, timeout=timeout)
            finally:
                LOG.debug('data_write offset=%d bytes=%d elapsed_ms=%.1f transport=pty',
                          offset, len(data), (time.monotonic() - started) * 1000)
            if rc == 0 and self.reply_matches(output, [str(offset), expected]):
                return
            if rc not in (0, 72) or attempt + 1 == FRAGMENT_ATTEMPTS:
                raise RuntimeError('remote fragment verification failed at byte {} (remote exit {}, attempt {})'.format(
                    offset, rc, attempt + 1))
            LOG.warning('upload_fragment_retry offset=%d attempt=%d rc=%d', offset, attempt + 1, rc)
            rc, _ = self.run(rollback, check=False)
            if rc:
                raise RuntimeError('unable to safely retry fragment at byte {}'.format(offset))

    def run_short(self, command, check=True, timeout=None, cleanup=False):
        if needs_script(command):
            raise ValueError('file transfer command exceeds the 200-byte ASCII budget; use a shorter remote path')
        rc, output = self.execute(command, self.timeout if timeout is None else timeout, cleanup=cleanup)
        if rc and check:
            raise RuntimeError('remote file step failed (exit {}): {}'.format(rc, output))
        return rc, output

    def retryable_step(self, command, timeout):
        try:
            return self.run_short(command, check=False, timeout=timeout)
        except RuntimeError as exc:
            # Only retry a command with known or recovered shell boundaries.
            if not getattr(exc, 'recovered', False):
                raise
            return exc.rc, ''

    def probe_base64(self, *, decode, timeout):
        sample, args, expected = ('YQ==', ' -d', 'a') if decode else ('a', '', 'YQ==')
        command = "printf %s '{}' | {}{}".format(sample, REMOTE_BASE64, args)
        rc, output = self.run_short(command, check=False, timeout=timeout)
        if rc or output.strip() != expected:
            raise RuntimeError(REMOTE_BASE64 + ' is missing or did not pass the remote stdin probe')

    def size_and_sha256(self, path, timeout, *, use_stat=False):
        size_command = ('stat -Lc %s -- ' if use_stat else 'wc -c < ') + path
        hash_command = 'sha256sum < ' + path
        combined = size_command + ' && ' + hash_command
        if needs_script(combined):
            size = self.run_short(size_command, timeout=timeout)[1].strip()
            digest = self.run_short(hash_command, timeout=timeout)[1].split()
        else:
            output = self.run_short(combined, timeout=timeout)[1].splitlines()
            size = output[0].strip() if len(output) == 2 else ''
            digest = output[1].split() if len(output) == 2 else []
        if not re.fullmatch(r'[0-9]+', size) or not digest or not SHA256.fullmatch(digest[0]):
            raise RuntimeError('invalid remote file size or SHA-256')
        return int(size), digest[0]

    @staticmethod
    def read_window(path, offset, window, program):
        # Window sizes are powers of two, so downsizing preserves this offset.
        block, remainder = divmod(offset, window)
        if remainder:
            raise ValueError('unaligned transfer window')
        return 'dd bs={} skip={} count=1 2>/dev/null < {} | {}'.format(window, block, path, program)

    def read_slice(self, path, offset, size, window, timeout, report, expected_sha256=None):
        deadline = None
        for attempt in range(DOWNLOAD_RETRIES + 1):
            limit = timeout if deadline is None else retry_timeout(deadline, timeout)
            rc, output = self.retryable_step(self.read_window(path, offset, window, REMOTE_BASE64), limit)
            count = min(window, size - offset)
            if rc:
                reason = 'remote_exit_{}'.format(rc)
            else:
                try:
                    data = base64.b64decode(''.join(output.split()), validate=True)
                except (ValueError, binascii.Error):
                    reason = 'base64_decode'
                else:
                    if len(data) != count:
                        reason = 'length_expected_{}_received_{}'.format(count, len(data))
                    elif expected_sha256 and hashlib.sha256(data).hexdigest() != expected_sha256:
                        reason = 'slice_sha256'
                    else:
                        LOG.debug('download_slice_verified offset=%d bytes=%d window=%d retries=%d',
                                  offset, count, window, attempt)
                        return data, window, attempt
            if attempt == DOWNLOAD_RETRIES:
                break
            smaller = max(MIN_DOWNLOAD_BLOCK, window // 2)
            LOG.info('download_slice_retry offset=%d bytes=%d window=%d next_window=%d retry=%d reason=%s',
                     offset, count, window, smaller, attempt + 1, reason)
            report(offset)
            if deadline is None:
                deadline = time.monotonic() + RETRY_WINDOW_TIMEOUT
            window = smaller
        raise RuntimeError('download slice at byte {} could not be verified after {} retries ({})'.format(
            offset, DOWNLOAD_RETRIES, reason))

    def repair_ranges(self, path, size, minimum, read_local, repair, timeout, report):
        """Bisect only differing ranges, then repair the affected leaves."""
        deadline = time.monotonic() + REPAIR_TIMEOUT

        def check(offset, window):
            report(offset)
            command = self.read_window(path, offset, window, 'sha256sum')
            _, output = self.run_short(command, timeout=retry_timeout(deadline, timeout))
            digest = re.fullmatch(r'([0-9a-f]{64})[ \t]+-', output.strip())
            if not digest:
                raise RuntimeError('remote range checksum could not be verified at byte {}'.format(offset))
            expected = digest.group(1)
            data = read_local(offset, min(window, size - offset))
            if hashlib.sha256(data).hexdigest() == expected:
                return 0
            if window == minimum:
                LOG.info('transfer_range_repair offset=%d bytes=%d', offset, len(data))
                repair(offset, data, expected, deadline)
                return 1
            half = window // 2
            repaired = check(offset, half)
            if offset + half < size:
                repaired += check(offset + half, half)
            return repaired

        window = max(minimum, min(REPAIR_WINDOW, 1 << (max(1, size) - 1).bit_length()))
        return sum(check(offset, window) for offset in range(0, size, window))

    def download(self, path, send, stream=None, *, progress=False):
        timeout = self.download_timeout or DOWNLOAD_STEP_TIMEOUT
        self.run_short('test -f ' + path, timeout=timeout)
        size, expected_sha256 = self.size_and_sha256(path, timeout, use_stat=True)
        if size:
            self.probe_base64(decode=False, timeout=timeout)
        report = progress_reporter(send, progress)
        md5_hash, sha256 = md5(), hashlib.sha256()
        window, ceiling, streak = DOWNLOAD_BLOCK, MAX_DOWNLOAD_BLOCK, 0
        offset, retries = 0, 0
        LOG.info('download_started bytes=%d window=%d min=%d max=%d',
                 size, window, MIN_DOWNLOAD_BLOCK, ceiling)

        # New clients receive progress while a verified copy is assembled.
        # Legacy RPC clients continue receiving the original streaming frames.
        holding = tempfile.TemporaryFile() if progress else contextlib.nullcontext()
        with holding as staged:
            while offset < size:
                data, used, retry_count = self.read_slice(path, offset, size, window, timeout, report)
                retries += retry_count
                if retry_count:
                    ceiling, streak = used, 0
                elif len(data) == used:
                    streak += 1
                window = used
                md5_hash.update(data)
                sha256.update(data)
                if staged is None:
                    for index in range(0, len(data), BLOCK):
                        send(block_frame(offset + index, data[index:index + BLOCK], stream))
                else:
                    staged.write(data)
                offset += len(data)
                report(offset)
                candidate = window * 2
                if (streak >= DOWNLOAD_PROBE_AFTER and candidate <= ceiling and
                        offset % candidate == 0 and size - offset >= candidate):
                    LOG.info('download_slice_probe offset=%d window=%d next_window=%d', offset, window, candidate)
                    window, streak = candidate, 0

            if sha256.hexdigest() != expected_sha256:
                if staged is None:
                    raise RuntimeError('remote file changed or download SHA-256 verification failed')
                LOG.info('download_checksum_fallback bytes=%d', size)
                if self.size_and_sha256(path, timeout, use_stat=True) != (size, expected_sha256):
                    raise RuntimeError('remote file changed during download')

                def local_read(position, count):
                    staged.seek(position)
                    return staged.read(count)

                def repair(position, prior, expected, deadline):
                    nonlocal retries
                    data, _, count = self.read_slice(
                        path, position, position + len(prior), MIN_DOWNLOAD_BLOCK,
                        retry_timeout(deadline, timeout), report, expected_sha256=expected)
                    staged.seek(position)
                    staged.write(data)
                    retries += count + 1

                self.repair_ranges(path, size, MIN_DOWNLOAD_BLOCK, local_read, repair, timeout, report)
                md5_hash, sha256 = md5(), hashlib.sha256()
                staged.seek(0)
                for data in blocks(staged, block_size=REPAIR_WINDOW):
                    md5_hash.update(data)
                    sha256.update(data)
                if sha256.hexdigest() != expected_sha256:
                    raise RuntimeError('download SHA-256 verification failed after range repair')

            if staged is not None:
                staged.seek(0)
                offset = 0
                for data in blocks(staged):
                    send(block_frame(offset, data, stream))
                    offset += len(data)
        LOG.info('transfer_verified direction=download bytes=%d retries=%d sha256=%s',
                 size, retries, expected_sha256)
        return dict(size=size, md5=md5_hash.hexdigest(), sha256=expected_sha256, retries=retries)

    def upload_chunks(self, source, path, timeout, report):
        width = min(UPLOAD_CHUNK, FRAGMENT_LINE_BYTES - len("printf %s '' >> " + path))
        width -= width % 4
        minimum = min(width, 32)
        offset, retries, attempts = 0, 0, 0
        deadline = None
        LOG.info('upload_chunks_started encoded_chunk=%d', width)
        while True:
            chunk = source.read(width // 4 * 3)
            if not chunk:
                break
            data = base64.b64encode(chunk).decode('ascii')
            operator = '>>' if offset else '>'
            command = "printf %s '{}' {} {}".format(data, operator, path)
            limit = timeout if deadline is None else retry_timeout(deadline, timeout)
            rc, _ = self.retryable_step(command, limit)
            if not rc:
                offset += len(data)
                attempts = 0
                deadline = None
                LOG.debug('upload_chunk_written offset=%d encoded_bytes=%d width=%d',
                          offset - len(data), len(data), width)
                report(offset)
                continue
            if attempts == UPLOAD_RETRIES:
                raise RuntimeError('upload chunk at encoded byte {} failed after {} retries (remote exit {})'.format(
                    offset, attempts, rc))
            attempts += 1
            retries += 1
            smaller = max(minimum, (width // 8) * 4)
            LOG.info('upload_chunk_retry offset=%d width=%d next_width=%d retry=%d remote_exit=%d',
                     offset, width, smaller, attempts, rc)
            if deadline is None:
                deadline = time.monotonic() + RETRY_WINDOW_TIMEOUT
            report(offset)
            # The failing append may already have written some or all of its data.
            self.run_short('truncate -s {} -- {}'.format(offset, path),
                           timeout=retry_timeout(deadline, timeout))
            source.seek(offset // 4 * 3)
            width = smaller
        if not offset:
            self.run_short(': > ' + path, timeout=timeout)
        return offset, retries

    def repair_upload(self, source, path, encoded_size, timeout, report):
        # Restore the expected length before comparing aligned digest ranges.
        self.run_short('truncate -s {} -- {}'.format(encoded_size, path), timeout=timeout)
        minimum = 128

        def local_read(offset, count):
            source.seek(offset // 4 * 3)
            return base64.b64encode(source.read(count // 4 * 3))

        def restore(offset, data, _expected, deadline):
            digest = hashlib.sha256(data).hexdigest()
            for attempt in range(UPLOAD_RETRIES + 1):
                position = 0
                while position < len(data):
                    write = 'dd of={} bs=1 seek={} conv=notrunc 2>/dev/null'.format(path, offset + position)
                    limit = FRAGMENT_LINE_BYTES - len("printf %s '' | " + write)
                    chunk = data[position:position + min(limit, minimum >> attempt)].decode('ascii')
                    command = "printf %s '{}' | {}".format(chunk, write)
                    rc, _ = self.retryable_step(command, retry_timeout(deadline, timeout))
                    if rc:
                        break
                    position += len(chunk)
                if position == len(data):
                    verify = self.read_window(path, offset, minimum, 'sha256sum')
                    _, output = self.run_short(verify, timeout=retry_timeout(deadline, timeout))
                    if output.split()[:1] == [digest]:
                        return
                if attempt < UPLOAD_RETRIES:
                    LOG.info('upload_range_retry offset=%d retry=%d', offset, attempt + 1)
                    report(offset)
            raise RuntimeError('upload repair at encoded byte {} could not be verified'.format(offset))

        return self.repair_ranges(path, encoded_size, minimum, local_read, restore, timeout, report)

    def transfer(self, direction, request, reader, send, journal=None):
        remote = request.get('remote')
        if direction == 'get':
            return self.download(remote_path(remote), send, progress=request.get('download_progress') is True)
        client_block = request.get('max_upload_block', MIN_FAST_UPLOAD_BLOCK)
        if type(client_block) is not int or client_block <= 0:
            raise ValueError('invalid client upload block size')
        return self.put(remote, reader, send, request.get('mode', '0644'),
                        request.get('backup') is True, request.get('clear_pyc') is True,
                        journal=journal, client_block=client_block,
                        progress=request.get('upload_progress') is True)

    def put(self, remote, reader, send, mode, backup, clear_pyc, journal=None,
            client_block=MIN_FAST_UPLOAD_BLOCK, progress=False):
        if not isinstance(mode, str) or not re.fullmatch(r'0?[0-7]{3}', mode):
            raise ValueError('mode must be an octal permission such as 0644')
        path = remote_path(remote)
        directory, slash, name = remote.rpartition('/')
        parent = directory + slash

        def files(nonce):
            return '/tmp/rb_' + nonce, remote_path(parent + '.rb-' + nonce + '.part')

        def clean_upload(nonce, original_error, *, staging=True, output=True):
            scratch, part = files(nonce)
            commands = []
            if staging:
                commands.append('rm -rf -- ' + scratch)
            if output:
                commands.append('rm -f -- {} {}.bak'.format(part, part))
            failure = None
            for command in commands:
                try:
                    self.run_short(command, timeout=min(self.timeout or CLEANUP_TIMEOUT, CLEANUP_TIMEOUT),
                                   cleanup=True)
                except Exception as exc:
                    failure = failure or exc
            if failure is not None:
                if original_error is None:
                    raise failure
                original_error.args = (str(original_error) + '; remote temporary file cleanup failed: ' + str(failure),)
                return False
            return True

        if journal is not None and journal.exists():
            previous = journal.read_text(encoding='ascii').strip()
            if re.fullmatch(r'[0-9a-f]{32}', previous):
                # Recover an upload interrupted before the protocol upgrade.
                old = path + '.rb-' + previous + '.part'
                self.run_short('rm -f -- ' + old, cleanup=True)
                self.run_short('rm -f -- ' + old + '.bak', cleanup=True)
            elif re.fullmatch(r'v2:[A-Za-z0-9_-]{14}', previous):
                clean_upload(previous[3:], None)
            else:
                raise RuntimeError('invalid local upload recovery record')
            journal.unlink()
            LOG.info('upload_staging_recovered')

        # 80 random bits, encoded in 14 ASCII characters so the append
        # command has room for a full 160-character Base64 chunk.
        nonce = secrets.token_urlsafe(10)
        scratch, part = files(nonce)
        timeout = min(self.timeout or UPLOAD_BLOCK_TIMEOUT, UPLOAD_BLOCK_TIMEOUT)
        commit = 'mv -fT -- {} {}'.format(part, path)
        backup_path = remote_path(remote + '.bak')
        backup_copy = 'cp -T --remove-destination -- {} {}.bak'.format(path, part)
        backup_commit = 'mv -fT -- {}.bak {}'.format(part, backup_path)
        pyc_path = remote_path(remote + 'c')
        cache_path = remote_path(parent + '__pycache__/' + (name[:-3] if name.endswith('.py') else name)) + '.*.pyc'
        cleanup_part = 'rm -f -- {} {}.bak'.format(part, part)
        reserve_part = '(umask 077; set -C; : > {})'.format(part)
        encoded_file = scratch + '/b'
        decode = '{} -d < {} > {}'.format(REMOTE_BASE64, encoded_file, part)
        decompress_limit = 'gzip -dc -- {}/z > {}'.format(scratch, part)
        commands = [commit, cleanup_part, reserve_part, decode, decompress_limit]
        if backup:
            commands.extend([backup_copy, backup_commit, 'test -e {} || test -L {}'.format(path, path)])
        if clear_pyc:
            commands.extend(['rm -f -- ' + pyc_path, 'rm -f -- ' + cache_path])
        if any(needs_script(command) for command in commands):
            raise ValueError('file transfer command exceeds the 200-byte ASCII budget; use a shorter remote path')

        max_block = min(client_block, FAST_UPLOAD_BLOCK)
        send(dict(ready=True, max_block=max_block))
        with tempfile.TemporaryFile() as source, tempfile.TemporaryFile() as zipped:
            offset, digest, sha256 = 0, md5(), hashlib.sha256()
            while True:
                frame = read_frame(reader)
                if frame.get('done') is True:
                    check_meta(frame.get('size'), frame.get('md5'))
                    if (frame['size'], frame['md5']) != (offset, digest.hexdigest()):
                        raise RuntimeError('upload length or client MD5 mismatch')
                    if frame.get('sha256', sha256.hexdigest()) != sha256.hexdigest():
                        raise RuntimeError('upload client SHA-256 mismatch')
                    break
                data = decode_block(frame, offset, max_block)
                source.write(data)
                digest.update(data)
                sha256.update(data)
                offset += len(data)
                send(dict(offset=offset))

            source.seek(0)
            with gzip.GzipFile(fileobj=zipped, mode='wb', compresslevel=6, mtime=0) as compressor:
                shutil.copyfileobj(source, compressor)
            compressed = zipped.tell() < offset and self.run_short(
                'command -v gzip >/dev/null', check=False, timeout=timeout)[0] == 0
            LOG.info('upload_short_commands bytes=%d gzip=%s', offset, compressed)
            self.probe_base64(decode=True, timeout=timeout)
            data_file = zipped if compressed else source
            data_file.seek(0)
            report = progress_reporter(send, progress)
            error = None
            staged = created = False
            if journal is not None:
                journal.parent.mkdir(parents=True, exist_ok=True)
                with journal.open('x', encoding='ascii') as record:
                    record.write('v2:' + nonce + '\n')
            try:
                staged = True
                rc, _ = self.run_short('(umask 077; mkdir -- {})'.format(scratch), check=False, timeout=timeout)
                if rc:
                    staged = False
                    raise RuntimeError('unable to create remote upload staging directory (exit {})'.format(rc))
                sent, retries = self.upload_chunks(data_file, encoded_file, timeout, report)
                created = True
                rc, _ = self.run_short(reserve_part, check=False, timeout=timeout)
                if rc:
                    created = False
                    raise RuntimeError('unable to reserve remote upload destination temporary file (exit {})'.format(rc))
                decode_steps = [decode]
                if compressed:
                    decode_gzip = '{} -d < {} > {}/z'.format(REMOTE_BASE64, encoded_file, scratch)
                    combined = decode_gzip + ' && ' + decompress_limit
                    decode_steps = [decode_gzip, decompress_limit] if needs_script(combined) else [combined]
                expected = (offset, sha256.hexdigest())
                for attempt in range(2):
                    rc = 0
                    for command in decode_steps:
                        rc, _ = self.retryable_step(command, timeout)
                        if rc:
                            break
                    if not rc and self.size_and_sha256(part, timeout) == expected:
                        break
                    if attempt:
                        raise RuntimeError('uploaded file size or SHA-256 verification failed after repair')
                    LOG.info('upload_checksum_fallback encoded_bytes=%d decode_exit=%d', sent, rc)
                    report(sent)
                    retries += max(1, self.repair_upload(data_file, encoded_file, sent, timeout, report))
                if backup:
                    exists = self.run_short('test -e {} || test -L {}'.format(path, path), check=False)[0]
                    if exists == 0:
                        self.run_short(backup_copy)
                        self.run_short(backup_commit)
                    elif exists != 1:
                        raise RuntimeError('unable to check existing remote file for backup')
                chmod = 'chmod {} -- {}'.format(mode, part)
                combined = chmod + ' && ' + commit
                if needs_script(combined):
                    self.run_short(chmod)
                    self.run_short(commit)
                else:
                    self.run_short(combined)
                created = False
                if clear_pyc:
                    try:
                        self.run_short('rm -f -- ' + pyc_path)
                        self.run_short('rm -f -- ' + cache_path)
                    except Exception as exc:
                        raise RuntimeError('file replaced, but clearing pyc failed: ' + str(exc)) from exc
                LOG.info('transfer_verified direction=upload bytes=%d retries=%d sha256=%s',
                         offset, retries, expected[1])
                return dict(size=offset, md5=digest.hexdigest(), sha256=expected[1], retries=retries)
            except BaseException as exc:
                error = exc
                raise
            finally:
                if clean_upload(nonce, error, staging=staged, output=created) and journal is not None:
                    journal.unlink()

    def exec_bytes(self, command, send, encoding='utf-8'):
        payload = (command + '\n').encode(encoding)
        nonce = secrets.token_hex(16)
        script = '"$HOME/.remote_bridge_tmp/{}"'.format(nonce)
        directory = script + '.d'
        stdout, stderr = directory + '/out', directory + '/err'
        error = None
        try:
            self.run('umask 077; [ ! -L "$HOME/.remote_bridge_tmp" ] && '
                     'mkdir -p -- "$HOME/.remote_bridge_tmp" && '
                     'chmod 700 -- "$HOME/.remote_bridge_tmp" && mkdir -- ' + directory)
            self.run('umask 077; set -C; : > ' + script)
            for offset in range(0, len(payload), BLOCK):
                self.append(script, offset, payload[offset:offset + BLOCK])
            if self.sha256(script) != hashlib.sha256(payload).hexdigest():
                raise RuntimeError('temporary script checksum mismatch')
            self.run('chmod +x -- ' + script)
            wrapped = 'sh ' + script + ' > ' + stdout + ' 2> ' + stderr
            try:
                rc, _ = self.run(wrapped, check=False)
                result = dict(rc=rc)
            except RuntimeError as exc:
                if getattr(exc, 'rc', None) != 124 or not getattr(exc, 'recovered', False):
                    raise
                result = dict(rc=124, timeout=str(exc), partial=True)
            for name, path in (('stdout', stdout), ('stderr', stderr)):
                result[name] = self.download(path, send, name)
            return result
        except BaseException as exc:
            error = exc
            raise
        finally:
            self.cleanup('[ ! -L "$HOME/.remote_bridge_tmp" ] && rm -rf -- ' +
                         directory + ' ' + script, error)


def upload_local(local, reader, send, force_lf):
    with open(local, 'rb') as source:
        ready = read_frame(reader)
        if ready.get('ready') is not True:
            raise RuntimeError('remote did not initialize upload')
        block_size = ready.get('max_block', BLOCK)
        if type(block_size) is not int or not 0 < block_size <= FAST_UPLOAD_BLOCK:
            raise RuntimeError('invalid upload block size')
        offset, digest, sha256 = 0, md5(), hashlib.sha256()
        for data in blocks(source, force_lf, block_size):
            send(block_frame(offset, data))
            offset += len(data)
            digest.update(data)
            sha256.update(data)
            if read_frame(reader).get('offset') != offset:
                raise RuntimeError('upload acknowledgement offset mismatch')
        send(dict(done=True, size=offset, md5=digest.hexdigest(), sha256=sha256.hexdigest()))
        reply = read_frame(reader)
        while reply.get('progress') is True:
            reply = read_frame(reader)
        if (reply.get('done'), reply.get('size'), reply.get('md5')) != (True, offset, digest.hexdigest()):
            raise RuntimeError('remote upload verification failed')
        if reply.get('sha256', sha256.hexdigest()) != sha256.hexdigest():
            raise RuntimeError('remote upload SHA-256 mismatch')
        return reply


def receive_data(reader, targets):
    offsets = dict.fromkeys(targets, 0)
    hashes = {name: md5() for name in targets}
    sha256 = {name: hashlib.sha256() for name in targets}
    while True:
        frame = read_frame(reader)
        if frame.get('progress') is True:
            continue
        if frame.get('done') is True:
            for name in targets:
                meta = frame if name is None else frame.get(name, {})
                check_meta(meta.get('size'), meta.get('md5'))
                if (meta['size'], meta['md5']) != (offsets[name], hashes[name].hexdigest()):
                    raise RuntimeError('received file MD5 or length mismatch')
                if meta.get('sha256', sha256[name].hexdigest()) != sha256[name].hexdigest():
                    raise RuntimeError('received file SHA-256 mismatch')
            return frame
        name = frame.get('stream')
        if name not in targets:
            raise RuntimeError('unexpected output stream')
        data = decode_block(frame, offsets[name])
        targets[name].write(data)
        hashes[name].update(data)
        sha256[name].update(data)
        offsets[name] += len(data)


def download_local(local, reader):
    part = Path(str(local) + '.part')
    # Exclusive creation means a failed transfer never deletes an existing .part.
    file = part.open('xb')
    replaced = False
    try:
        with file:
            result = receive_data(reader, {None: file})
        os.replace(part, local)
        replaced = True
        return result
    finally:
        if not replaced:
            with contextlib.suppress(FileNotFoundError):
                part.unlink()


def exec_local(reader):
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        reply = receive_data(reader, {'stdout': stdout, 'stderr': stderr})
        for file, target in ((stdout, sys.stdout), (stderr, sys.stderr)):
            target.flush()
            file.seek(0)
            decoder = None
            if target is sys.stderr and target.isatty():
                encoding = remote_text_encoding(file.read(8192))
                file.seek(0)
                decoder = codecs.getincrementaldecoder(encoding)(errors='replace')
            while True:
                data = file.read(65536)
                if not data:
                    break
                if decoder is None:
                    target.buffer.write(data)
                else:
                    target.write(decoder.decode(data))
            if decoder is not None:
                target.write(decoder.decode(b'', final=True))
            target.flush()
        if reply.get('partial'):
            print(reply['timeout'] + '; recovered partial output; remote child exit not confirmed',
                  file=sys.stderr)
        return int(reply['rc'])
