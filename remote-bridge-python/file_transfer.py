"""Binary transactions over the bridge's authenticated RPC and shell PTY."""
import base64
import binascii
import codecs
import contextlib
import gzip
import hashlib
import io
import json
import logging
import socket
import os
from pathlib import Path
import re
import secrets
import shlex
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
DOWNLOAD_BLOCK = 8 * 1024
FAST_DOWNLOAD_BLOCK = 32 * 1024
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
        prefix, value = '"$HOME"/', value[2:]
    if not value.isascii():
        octal = ''.join('\\{:03o}'.format(byte) for byte in value.encode('utf-8'))
        return prefix + '"$(printf \'' + octal + '\')"'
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


class RemoteFiles:
    """Caller holds the session execution lock throughout a transaction."""
    def __init__(self, execute, timeout, download_timeout=None, fast=False, trace_failure=None):
        self.execute, self.timeout = execute, timeout
        self.download_timeout = download_timeout
        self.fast = fast
        self.fell_back = False
        self.trace_failure = trace_failure
        reply_id = secrets.token_hex(8)
        self.reply_begin = '~' + reply_id + '<'
        self.reply_end = '>' + reply_id + '~'

    def reply_command(self, fields, values, body=None):
        # Leave a newline before the frame so a stray PTY prefix is outside it.
        header = '\\n\\n' + self.reply_begin + fields
        if body is None:
            return 'printf {} {}'.format(shlex.quote(header + self.reply_end + '\\n'), values)
        return 'printf {} {} && {} && printf {}'.format(
            shlex.quote(header + '\\n'), values, body, shlex.quote(self.reply_end + '\\n'))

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

    def file_checksums(self, path, timeout=None):
        reply = self.reply_command('%s %s %s', '"$n" "${m%% *}" "${h%% *}"')
        command = ('p={}; [ -f "$p" ] && n=$(wc -c < "$p") && '
                   'm=$(md5sum < "$p") && h=$(sha256sum < "$p") && {}').format(path, reply)
        for attempt in range(2):
            _, output = self.run(command, timeout=timeout)
            try:
                size, digest, sha256 = self.reply_payload(output).split()
                if not re.fullmatch(r'[0-9]+', size) or not DIGEST.fullmatch(digest) or not SHA256.fullmatch(sha256):
                    raise ValueError('invalid size or digest inside PTY reply frame')
                return int(size), digest, sha256
            except ValueError as exc:
                if self.trace_failure:
                    self.trace_failure('file_metadata', output)
                if attempt:
                    raise RuntimeError('invalid remote file metadata: ' + str(exc)) from exc
                LOG.warning('file_metadata_retry: %s', exc)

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

    def batch_receiver(self, path, sentinel):
        # Stage this fixed receiver once. Per-block settings arrive as data
        # after the begin marker, while the caller holds the shell lock.
        reply = self.reply_command('%s %s %s', '"$off" "$end" "$h"')
        short_reply = self.reply_command('length %s %s %s', '"$off" "$n" "${#b}"')
        return ('IFS=" " read -r tag off end n digest method extra || exit 72\n'
                'b=; ok=; while IFS= read -r v; do\n'
                '[ "$v" = {sentinel} ] && {{ ok=1; break; }}\n'
                'case "$v" in ": "*) b="$b${{v#": "}}" ;; esac\ndone\n'
                '[ "$tag" = : ] && [ -z "$extra" ] && [ "$ok" = 1 ] || exit 72\n'
                'for x in "$off" "$end" "$n"; do case "$x" in ""|*[!0-9]*) exit 72;; esac; done\n'
                'if [ "${{#b}}" -ne "$n" ]; then {short_reply}; exit 72; fi\n'
                'h=$(printf "%s %s %s %s\\n%s" "$off" "$end" "$n" "$method" "$b" | sha256sum)\n'
                'h=${{h%% *}}\n'
                '[ "$h" = "$digest" ] || exit 72\n'
                'p={path}; size=$(wc -c < "$p") || exit 71\n'
                '[ "$size" -ge "$off" ] && [ "$size" -le "$end" ] || exit 71\n'
                '[ "$size" -eq "$off" ] || truncate -s "$off" -- "$p" || exit 71\n'
                'case "$method" in gzip) printf %s "$b" | base64 -d | gzip -dc >> "$p" || exit 72;;\n'
                'raw) printf %s "$b" | base64 -d >> "$p" || exit 72;; *) exit 72;; esac\n'
                '[ "$(wc -c < "$p")" -eq "$end" ] || exit 72\n'
                '{reply}').format(sentinel=shlex.quote(sentinel), path=path, reply=reply,
                                  short_reply=short_reply)

    def append_batch(self, path, offset, data, compress, receiver, sentinel):
        packed = gzip.compress(data, compresslevel=1) if compress else data
        compressed = len(packed) < len(data)
        encoded = base64.b64encode(packed if compressed else data).decode('ascii')
        method = 'gzip' if compressed else 'raw'
        end = offset + len(data)
        header = '{} {} {} {}'.format(offset, end, len(encoded), method)
        expected = hashlib.sha256((header + '\n' + encoded).encode('ascii')).hexdigest()
        lines = [': {} {} {} {} {}'.format(offset, end, len(encoded), expected, method)]
        lines.extend(': ' + encoded[i:i + 96] for i in range(0, len(encoded), 96))
        # If the remote reader exits early, the remaining lines are harmless
        # colon commands in the interactive shell.
        lines.append(sentinel)
        timeout = min(self.timeout or UPLOAD_BLOCK_TIMEOUT, UPLOAD_BLOCK_TIMEOUT)
        for attempt in range(2):
            try:
                rc, output = self.execute(receiver, timeout, packed=True, input_lines=lines,
                                          reuse_packet=True, input_offset=offset)
            except RuntimeError as exc:
                if not getattr(exc, 'recovered', False):
                    raise
            else:
                if rc == 0 and self.reply_matches(output, [str(offset), str(end), expected]):
                    return True
                if rc not in (0, 72):
                    raise RuntimeError('remote batch append failed at byte {} (exit {})'.format(offset, rc))
                if rc == 72:
                    remote_count = re.search(re.escape(self.reply_begin) + r'length ' +
                                             str(offset) + ' ' + str(len(encoded)) +
                                             r' ([0-9]{1,8})' + re.escape(self.reply_end), output)
                    LOG.warning('upload_block_rejected offset=%d expected_encoded=%d received_encoded=%s',
                                offset, len(encoded), remote_count.group(1) if remote_count else 'unknown')
                    if self.trace_failure:
                        self.trace_failure('upload_block_rejected', output)
            if not attempt:
                LOG.warning('upload_batch_retry offset=%d bytes=%d', offset, len(data))
        self.run('p={path}; n=$(wc -c < "$p") && [ "$n" -ge {off} ] && [ "$n" -le {end} ] && '
                 'truncate -s {off} -- "$p"'.format(path=path, off=offset, end=end))
        LOG.warning('upload_batch_fallback offset=%d bytes=%d', offset, len(data))
        self.fell_back = True
        return False

    def read_download_block(self, path, offset, count, *, window, compressed=False, attempts=2):
        block, remainder = divmod(offset, window)
        if remainder:
            raise ValueError('unaligned download block offset')
        reply = self.reply_command('%s %s %s', '"$off" "${#b}" "${h%% *}"',
                                   body='printf "%s\\n" "$b" | fold -w 72')
        # Use block-aligned dd for older coreutils. A short final read is
        # expected at EOF and checked explicitly after decoding.
        command = ('block=$1\n'
                   'case "$block" in ""|*[!0-9]*) exit 73;; esac\n'
                   'if (set -o pipefail) 2>/dev/null; then set -o pipefail; fi\n'
                   'p={path}; off=$((block * {window}))\n'
                   'b=$(dd if="$p" bs={window} skip="$block" count=1 2>/dev/null{compress}'
                   ' | base64 | tr -d "\\n") || exit 73\n'
                   'h=$(printf %s "$b" | sha256sum) || exit 73\n'
                   '{reply}').format(path=path, window=window,
                                     compress=' | gzip -1c' if compressed else '', reply=reply)
        for attempt in range(attempts):
            output = ''
            try:
                rc, output = self.execute(command, self.download_timeout, packed=True,
                                          block=block, reuse_packet=True)
                if rc:
                    raise ValueError('remote block reader failed at byte {} (exit {})'.format(offset, rc))
                header, _, payload = self.reply_payload(output).partition('\n')
                fields = header.split()
                if len(fields) != 3 or fields[0] != str(offset):
                    raise ValueError('remote read offset mismatch')
                encoded = ''.join(payload.split()).encode('ascii')
                if fields[1] != str(len(encoded)):
                    raise ValueError('remote read encoded length mismatch: expected {}, received {}'.format(
                        fields[1] if fields[1].isascii() and fields[1].isdigit() and len(fields[1]) <= 8
                        else 'invalid', len(encoded)))
                if hashlib.sha256(encoded).hexdigest() != fields[2]:
                    raise ValueError('remote read block checksum mismatch')
                data = base64.b64decode(encoded, validate=True)
                if compressed:
                    with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
                        data = source.read(count + 1)
                if len(data) != count:
                    raise ValueError('remote read block length mismatch: expected {} bytes, decoded {} '
                                     '(encoded {} bytes)'.format(count, len(data), len(encoded)))
                return data
            except (ValueError, RuntimeError, EOFError, OSError) as exc:
                if isinstance(exc, ValueError):
                    LOG.warning('download_block_rejected offset=%d expected_bytes=%d reason=%s',
                                offset, count, exc)
                if self.trace_failure and output:
                    self.trace_failure('download_block', output)
                if attempts == 1:
                    raise
                retryable = isinstance(exc, ValueError) or getattr(exc, 'recovered', False)
                if not retryable or attempt:
                    detail = 'download failed at byte {}: {}'.format(offset, exc)
                    rc = getattr(exc, 'rc', None)
                    if rc is not None:
                        exc.args = (detail,)
                        raise
                    raise RuntimeError(detail) from exc
                LOG.warning('download_fragment_retry offset=%d type=%s', offset, type(exc).__name__)

    def download(self, path, send, stream=None):
        timeout = self.download_timeout
        size, digest, expected_sha256 = self.file_checksums(path, timeout=timeout)
        local_hash = md5()
        local_sha256 = hashlib.sha256()
        offset = 0
        fast = self.fast and size > DOWNLOAD_BLOCK
        compress = fast and self.run('command -v gzip >/dev/null', check=False, timeout=timeout)[0] == 0
        while offset < size:
            if fast:
                try:
                    data = self.read_download_block(path, offset, min(FAST_DOWNLOAD_BLOCK, size - offset),
                                                    window=FAST_DOWNLOAD_BLOCK, compressed=compress, attempts=1)
                except (ValueError, RuntimeError, EOFError, OSError) as exc:
                    if not isinstance(exc, (ValueError, EOFError, OSError)) and not getattr(exc, 'recovered', False):
                        raise
                    LOG.warning('download_batch_fallback offset=%d type=%s', offset, type(exc).__name__)
                    self.fell_back = True
                    fast = False
                    continue
            else:
                data = self.read_download_block(path, offset, min(DOWNLOAD_BLOCK, size - offset),
                                                window=DOWNLOAD_BLOCK)
            local_hash.update(data)
            local_sha256.update(data)
            for index in range(0, len(data), BLOCK):
                send(block_frame(offset + index, data[index:index + BLOCK], stream))
            offset += len(data)
        if (local_hash.hexdigest() != digest or local_sha256.hexdigest() != expected_sha256 or
                self.file_checksums(path, timeout=timeout) != (size, digest, expected_sha256)):
            raise RuntimeError('remote file changed or checksum/length verification failed')
        return dict(size=size, md5=digest, sha256=expected_sha256)

    def put(self, path, reader, send, mode, backup, clear_pyc, journal=None,
            client_block=MIN_FAST_UPLOAD_BLOCK):
        if not isinstance(mode, str) or not re.fullmatch(r'0?[0-7]{3}', mode):
            raise ValueError('mode must be an octal permission such as 0644')

        def cleanup_command(nonce):
            scratch = path + '.rb-' + nonce + '.part'
            return 'rm -f -- {} {}.bak'.format(scratch, scratch)

        if journal is not None and journal.exists():
            previous = journal.read_text(encoding='ascii').strip()
            if not re.fullmatch(r'[0-9a-f]{32}', previous):
                raise RuntimeError('invalid local upload recovery record')
            self.cleanup(cleanup_command(previous), None)
            journal.unlink()
            LOG.info('upload_staging_recovered')

        nonce = secrets.token_hex(16)
        temp = path + '.rb-' + nonce + '.part'
        clean = cleanup_command(nonce)
        if journal is not None:
            journal.parent.mkdir(parents=True, exist_ok=True)
            with journal.open('x', encoding='ascii') as record:
                record.write(nonce + '\n')
        error = None
        committed = False
        try:
            self.run("(umask 077; set -C; : > {})".format(temp))
            max_block = min(client_block, FAST_UPLOAD_BLOCK) if self.fast else BLOCK
            batch_window = max_block
            compress = self.fast and self.run('command -v gzip >/dev/null', check=False)[0] == 0
            sentinel = ': rb_' + secrets.token_hex(8)
            receiver = self.batch_receiver(temp, sentinel)
            use_receiver = self.fast
            send(dict(ready=True, max_block=max_block) if self.fast else dict(ready=True))
            offset = 0
            digest = md5()
            sha256 = hashlib.sha256()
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
                position = 0
                while position < len(data):
                    chunk = data[position:position + batch_window]
                    if not use_receiver or not self.append_batch(temp, offset + position, chunk,
                                                                 compress, receiver, sentinel):
                        if len(chunk) > MIN_FAST_UPLOAD_BLOCK:
                            batch_window = max(MIN_FAST_UPLOAD_BLOCK, len(chunk) // 4)
                            continue
                        use_receiver = False
                        for index in range(0, len(chunk), BLOCK):
                            self.append(temp, offset + position + index, chunk[index:index + BLOCK])
                    position += len(chunk)
                digest.update(data)
                sha256.update(data)
                offset += len(data)
                send(dict(offset=offset))
            if self.file_checksums(temp) != (offset, digest.hexdigest(), sha256.hexdigest()):
                raise RuntimeError('uploaded file size or checksum mismatch')
            self.run('chmod {} -- {}'.format(mode, temp))
            if backup:
                self.run('p={}; o={}; if [ -e "$p" ] || [ -L "$p" ]; then '
                         'cp -T --remove-destination -- "$p" "$o.bak" && '
                         'mv -fT -- "$o.bak" "$p.bak"; fi'.format(path, temp))
            self.run('mv -fT -- {} {}'.format(temp, path))
            committed = True
            if clear_pyc:
                try:
                    self.run('p={}; name=${{p##*/}}; dir=.; case "$p" in */*) dir=${{p%/*}};; esac; '
                             'rm -f -- "${{p}}c" "$dir/__pycache__/${{name%.py}}".*.pyc'.format(path))
                except Exception as exc:
                    raise RuntimeError('file replaced, but clearing pyc failed: ' + str(exc)) from exc
            return dict(size=offset, md5=digest.hexdigest(), sha256=sha256.hexdigest())
        except BaseException as exc:
            error = exc
            raise
        finally:
            if (committed or self.cleanup(clean, error)) and journal is not None:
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
                     'chmod 700 -- "$HOME/.remote_bridge_tmp" && mkdir -- ' + directory +
                     ' && (set -C; : > ' + script + ')')
            sentinel = ': rb_' + secrets.token_hex(8)
            receiver = self.batch_receiver(script, sentinel)
            for offset in range(0, len(payload), MIN_FAST_UPLOAD_BLOCK):
                block = payload[offset:offset + MIN_FAST_UPLOAD_BLOCK]
                if not self.append_batch(script, offset, block, False, receiver, sentinel):
                    for index in range(0, len(block), BLOCK):
                        self.append(script, offset + index, block[index:index + BLOCK])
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
