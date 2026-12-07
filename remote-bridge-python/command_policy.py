"""Conservative command guard, not an OS sandbox or a hostile-host boundary."""
import shlex


class PolicyDenied(RuntimeError):
    rc = 126


def deny(reason):
    raise PolicyDenied('read-only policy: ' + reason)


def split_pipeline(command):
    parts = []
    start = 0
    quote = None
    index = 0
    while index < len(command):
        char = command[index]
        if ord(char) < 32 and char != '\t':
            deny('control characters and multiline commands are not allowed')
        if quote == "'":
            if char == "'":
                quote = None
        elif char == '\\':
            if index + 1 >= len(command) or ord(command[index + 1]) < 32:
                deny('invalid escape')
            index += 1
        elif char in ('$', '`'):
            deny('shell expansion and command substitution are not allowed')
        elif quote == '"':
            if char == '"':
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == '|':
            parts.append(command[start:index])
            start = index + 1
        elif char in '&;<>()[{}]*?~#':
            deny('shell operators, redirection, and unquoted glob syntax are not allowed')
        index += 1
    if quote:
        deny('unclosed quote')
    parts.append(command[start:])
    try:
        result = [shlex.split(part, comments=False, posix=True) for part in parts]
    except ValueError:
        deny('invalid quoting')
    if not all(result):
        deny('empty command or unsupported pipe operator')
    return result


# Each entry contains safe short flags, short options taking a value,
# long flags and long options taking a value. Unknown options fail closed.
OPTIONS = {
    'grep': ('EFGPinHhRrvlLcoqswxVzabIUy', 'efmABCdD',
             'extended-regexp fixed-strings basic-regexp perl-regexp ignore-case '
             'no-ignore-case invert-match word-regexp line-regexp line-number '
             'with-filename no-filename files-with-matches files-without-match '
             'count quiet silent recursive dereference-recursive only-matching '
             'text binary line-buffered null null-data no-messages byte-offset',
             'regexp file max-count after-context before-context context '
             'include exclude exclude-dir exclude-from binary-files devices directories color colour'),
    'ls': ('aAbBcCdDfFgGhHiklLmNnopqQrRsStuUvwxX1', '',
           'all almost-all directory human-readable inode numeric-uid-gid '
           'recursive reverse size classify file-type literal quote-name',
           'color colour sort time time-style format quoting-style hide ignore block-size'),
    'cat': ('AbEnstTuv', '', 'show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting', ''),
    'head': ('qv', 'nc', 'quiet silent verbose zero-terminated', 'lines bytes'),
    'tail': ('fFqv', 'nc', 'quiet silent verbose follow retry zero-terminated', 'lines bytes sleep-interval max-unchanged-stats pid'),
    'wc': ('clmwL', '', 'bytes chars lines words max-line-length', 'files0-from'),
    'echo': ('neE', '', '', ''),
    'sort': ('bdfghiMnRrscuVz', 'ktS',
             'ignore-leading-blanks dictionary-order ignore-case general-numeric-sort '
             'human-numeric-sort month-sort numeric-sort reverse stable check unique zero-terminated',
             'key field-separator buffer-size'),
    'uniq': ('cduz', 'fsw', 'count repeated unique zero-terminated',
             'skip-fields skip-chars check-chars'),
    'cut': ('nsz', 'bcfd', 'complement only-delimited zero-terminated',
            'bytes characters fields delimiter output-delimiter'),
    'stat': ('Lft', 'c', 'dereference file-system terse', 'format printf'),
    'du': ('abchHklLmsSx', 'd', 'all apparent-size bytes total human-readable summarize one-file-system', 'max-depth exclude block-size'),
    'df': ('ahHiklPT', 'tx', 'all human-readable inodes local portability print-type', 'type exclude-type block-size output'),
    'uname': ('asnrvmpio', '', 'all kernel-name nodename kernel-release kernel-version machine processor hardware-platform operating-system', ''),
    'id': ('agnruGz', '', 'group groups name real user zero', ''),
    'pwd': ('LP', '', 'logical physical', ''),
    'whoami': ('', '', '', ''),
    'uptime': ('ps', '', 'pretty since', ''),
    'free': ('bkmghwlt', 'sc', 'bytes kilo mega giga human wide lohi total', 'seconds count'),
    'hostname': ('aAdfisI', '', 'alias all-fqdns domain fqdn long ip-address all-ip-addresses short', ''),
}


def check_options(argv):
    name = argv[0]
    flags, values, long_flags, long_values = OPTIONS[name]
    long_flags = set(long_flags.split()) | {'help', 'version'}
    long_values = set(long_values.split())
    operands = []
    index = 1
    options = True
    while index < len(argv):
        word = argv[index]
        index += 1
        if word == '--' and options:
            options = False
            continue
        if not options or not word.startswith('-') or word == '-':
            operands.append(word)
            continue
        if word.startswith('--'):
            option, equals, _ = word[2:].partition('=')
            if option in long_values:
                if not equals:
                    if index >= len(argv):
                        deny('missing option value')
                    index += 1
            elif option not in long_flags or equals:
                deny('unsupported option for ' + name)
        else:
            for pos, char in enumerate(word[1:], 1):
                if char in values:
                    if pos == len(word) - 1:
                        if index >= len(argv):
                            deny('missing option value')
                        index += 1
                    break
                if char not in flags:
                    deny('unsupported option for ' + name)
    if name in ('hostname', 'uname', 'id', 'pwd', 'whoami', 'uptime', 'free') and operands:
        deny('unexpected operand for ' + name)
    if name == 'uniq' and len(operands) > 1:
        deny('uniq output-file operand is not allowed')


def check_find(argv):
    flags = {'-H', '-L', '-P', '-print', '-print0', '-a', '-and', '-o', '-or',
             '!', '-not', '(', ')', '-true', '-false', '-empty', '-readable',
             '-writable', '-executable', '-xdev', '-mount', '-follow', '-depth', '-prune'}
    values = {'-name', '-iname', '-path', '-ipath', '-regex', '-iregex', '-type',
              '-maxdepth', '-mindepth', '-size', '-mtime', '-mmin', '-atime',
              '-amin', '-ctime', '-cmin', '-user', '-group', '-uid', '-gid',
              '-perm', '-links', '-inum', '-newer', '-printf'}
    index = 1
    while index < len(argv):
        word = argv[index]
        index += 1
        if word in values:
            if index >= len(argv):
                deny('missing find predicate value')
            index += 1
        elif word not in flags and word.startswith('-'):
            deny('unsupported find predicate')


def compile_read_only(command):
    pipeline = split_pipeline(command)
    safe = []
    for argv in pipeline:
        name = argv[0]
        if name == 'find':
            check_find(argv)
        elif name in OPTIONS:
            check_options(argv)
        else:
            deny('command is not in the query allowlist')
        # Literal argv reconstruction prevents eval from interpreting arguments
        # as shell syntax and avoids expansion to option-looking filenames.
        safe.append('command ' + ' '.join(shlex.quote(value) for value in argv))
    return ' | '.join(safe)
