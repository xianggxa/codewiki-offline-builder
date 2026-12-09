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
DOWNLOAD_BLOCK = 8 * 1024 * 1024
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

    def base64_tool(self, *, decode, timeout):
        mode, source, expected = ('-d', 'YQ==', 'a') if decode else ('-w0', 'a', 'YQ==')
        if self.run_short('test -x /usr/bin/base64', check=False, timeout=timeout)[0] == 0:
            return '/usr/bin/base64'
        rc, output = self.run_short("printf %s '{}' | command base64 {}".format(source, mode),
                                    check=False, timeout=timeout)
        if rc or output.strip() != expected:
            raise RuntimeError('remote base64 does not support stdin with ' + mode + '; install /usr/bin/base64')
        return 'command base64'

    def size_and_sha256(self, path, timeout):
        size_command, hash_command = 'wc -c < ' + path, 'sha256sum < ' + path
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

    def download(self, path, send, stream=None):
        timeout = self.download_timeout
        self.run_short('test -f ' + path, timeout=timeout)
        size, expected_sha256 = self.size_and_sha256(path, timeout)
        local_md5, local_sha256 = md5(), hashlib.sha256()
        if size:
            tool = self.base64_tool(decode=False, timeout=timeout)
            for offset in range(0, size, DOWNLOAD_BLOCK):
                if size <= DOWNLOAD_BLOCK:
                    command = '{} -w0 < {}'.format(tool, path)
                else:
                    command = 'dd bs={} skip={} count=1 status=none < {} | {} -w0'.format(
                        DOWNLOAD_BLOCK, offset // DOWNLOAD_BLOCK, path, tool)
                _, output = self.run_short(command, timeout=timeout)
                try:
                    data = base64.b64decode(''.join(output.split()), validate=True)
                except (ValueError, binascii.Error) as exc:
                    raise RuntimeError('invalid base64 download at byte {}'.format(offset)) from exc
                if len(data) != min(DOWNLOAD_BLOCK, size - offset):
                    raise RuntimeError('download size mismatch at byte {}'.format(offset))
                local_md5.update(data)
                local_sha256.update(data)
                for index in range(0, len(data), BLOCK):
                    send(block_frame(offset + index, data[index:index + BLOCK], stream))
        if local_sha256.hexdigest() != expected_sha256:
            raise RuntimeError('remote file changed or download SHA-256 verification failed')
        return dict(size=size, md5=local_md5.hexdigest(), sha256=expected_sha256)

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
            if output:
                commands.append('rm -f -- {} {}.bak'.format(part, part))
            if staging:
                commands.append('rm -rf -- ' + scratch)
            if not commands:
                return True
            try:
                for command in commands:
                    self.run_short(command, timeout=min(self.timeout or CLEANUP_TIMEOUT, CLEANUP_TIMEOUT),
                                   cleanup=True)
            except Exception as exc:
                if original_error is None:
                    raise
                original_error.args = (str(original_error) + '; remote temporary file cleanup failed: ' + str(exc),)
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
        def decode_command(tool):
            return '{} -d < {}/b > {}'.format(tool, scratch, part)
        decompress_limit = 'gzip -dc -- {}/z > {}'.format(scratch, part)
        commands = [commit, cleanup_part, reserve_part, decode_command('command base64'),
                    decompress_limit]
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
            tool = self.base64_tool(decode=True, timeout=timeout)
            encoded_file = scratch + '/b'
            data_file = zipped if compressed else source
            data_file.seek(0)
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
                width = min(160, FRAGMENT_LINE_BYTES - len("printf %s '' >> " + encoded_file))
                raw_block = width // 4 * 3
                first, sent = True, 0
                next_progress = time.monotonic() + 5
                for chunk in blocks(data_file, block_size=raw_block):
                    encoded = base64.b64encode(chunk).decode('ascii')
                    self.run_short("printf %s '{}' {} {}".format(encoded, '>' if first else '>>',
                                                                encoded_file), timeout=timeout)
                    first = False
                    sent += len(encoded)
                    if progress and time.monotonic() >= next_progress:
                        send(dict(progress=True, encoded_bytes=sent))
                        next_progress = time.monotonic() + 5
                if first:
                    self.run_short(': > ' + encoded_file, timeout=timeout)
                created = True
                rc, _ = self.run_short(reserve_part, check=False, timeout=timeout)
                if rc:
                    created = False
                    raise RuntimeError('unable to reserve remote upload destination temporary file (exit {})'.format(rc))
                if compressed:
                    decode_gzip = '{} -d < {} > {}/z'.format(tool, encoded_file, scratch)
                    combined = decode_gzip + ' && ' + decompress_limit
                    if needs_script(combined):
                        self.run_short(decode_gzip, timeout=timeout)
                        self.run_short(decompress_limit, timeout=timeout)
                    else:
                        self.run_short(combined, timeout=timeout)
                else:
                    self.run_short(decode_command(tool), timeout=timeout)
                if self.size_and_sha256(part, timeout) != (offset, sha256.hexdigest()):
                    raise RuntimeError('uploaded file size or SHA-256 verification failed')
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
                return dict(size=offset, md5=digest.hexdigest(), sha256=sha256.hexdigest())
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
