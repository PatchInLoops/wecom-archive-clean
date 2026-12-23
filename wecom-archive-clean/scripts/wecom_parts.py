"""Read the compound message shapes in WeCom archive document 91774.

This module is shared by the collector and offline readers (Python 3.6+).
Only protocol item slots are traversed. The returned media metadata is
private. Store the item path for provenance, deduplicate downloads separately.
"""
import json
import re


_COMPOUND = ('mixed', 'chatrecord', 'note')
_MEDIA = ('image', 'file', 'voice', 'video', 'emotion')
_MAX_DEPTH = 12
_MAX_ITEMS = 4096
_MAX_FIELD = 2 * 1024 * 1024
_MAX_TOTAL = 8 * 1024 * 1024
_MAX_TEXT = 256 * 1024
_MAX_ISSUES = 64
_UNSAFE = re.compile(r'[\x00-\x1f\x7f\ud800-\udfff]')
_PRIVATE = re.compile(r'sdkfileid|encrypt_chat_msg|encrypt_random_key', re.I)
_CREDENTIAL = re.compile(
    r'token|secret|password|passwd|passphrase|authorization|cookie|credential|'
    r'api[_-]?key|access[_-]?key|private[_-]?key|aes[_-]?key|'
    r'密钥|私钥|令牌|密码|口令|凭据', re.I)


def _safe_literal(value):
    """Check decoded keys too, including JSON escapes, without reinterpreting text."""
    stack = [(value, 0)]
    remaining = _MAX_ITEMS
    while stack:
        obj, depth = stack.pop()
        remaining -= 1
        if depth > _MAX_DEPTH or remaining < 0:
            return False
        if isinstance(obj, (dict, list)):
            if len(obj) > remaining - len(stack):
                return False
            if isinstance(obj, dict):
                if any(_PRIVATE.search(key) or _CREDENTIAL.search(key)
                       or key.lower() in ('key', 'auth', 'pwd') for key in obj):
                    return False
                obj = obj.values()
            stack.extend((child, depth + 1) for child in obj)
        elif isinstance(obj, str) and (_PRIVATE.search(obj) or _CREDENTIAL.search(obj)):
            return False
    return True


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate key')
        value[key] = item
    return value


def _invalid(_):
    raise ValueError('invalid number')


def _integer(s):
    # Bound work on runtimes without an integer-string conversion limit.
    return int(s) if len(s) <= 20 else _invalid(s)


def _kind(name):
    if not isinstance(name, str) or len(name) > 48:
        return ''
    name = name.lower()
    if name.startswith('chatrecord') and name != 'chatrecord':
        name = name[len('chatrecord'):]
    return name


def media_metadata(kind, obj, path):
    fid = obj.get('sdkfileid')
    if (not isinstance(fid, str) or not 0 < len(fid) <= 16384
            or _UNSAFE.search(fid) or any(c.isspace() for c in fid)):
        return None
    media = {'sdkfileid': fid, '_type': kind, '_path': path}
    checksum = obj.get('md5sum')
    if checksum is not None and checksum != '':
        if not isinstance(checksum, str) or not re.fullmatch('[a-fA-F0-9]{32}', checksum):
            return None
        media['md5sum'] = checksum
    for key in ('filesize', 'voice_size', 'imagesize', 'play_length'):
        if key in obj:
            number = obj[key]
            if type(number) is not int or not 0 <= number < 2 ** 63:
                return None
            media[key] = number
    for key in ('filename', 'fileext'):
        value = obj.get(key)
        if isinstance(value, str) and len(value) <= 1024 and not _UNSAFE.search(value):
            media[key] = value
    return media


def parse_message(message):
    """Return text, media occurrences and bounded, content-free diagnostics.

    Input is a decrypted message dict. A malformed item leaves siblings
    readable. Nonempty issues mean completeness is unverified. Revocations,
    scope and the interpretation of text remain the caller's responsibility.
    """
    media, issues, lines = [], [], []
    result = {'text': '', 'fragments': lines, 'media': media, 'issues': issues}
    root = message.get('msgtype') if isinstance(message, dict) else None
    if root not in _COMPOUND:
        return result
    remaining = _MAX_ITEMS
    budget = _MAX_TOTAL
    text_left = _MAX_TEXT

    def issue(code, path):
        if len(issues) < _MAX_ISSUES:
            issues.append(code + '@' + path)
        elif len(issues) == _MAX_ISSUES:
            issues.append('ISSUE_LIMIT')

    def decode(value):
        nonlocal budget
        if not isinstance(value, str):
            return value
        if len(value) > _MAX_FIELD or len(value) > budget:
            raise ValueError('field limit')
        budget -= len(value)
        return json.loads(value, object_pairs_hook=_unique, parse_int=_integer,
                          parse_constant=_invalid)

    def add_text(value, path, envelope=False):
        nonlocal text_left
        if not isinstance(value, str) or len(value) > _MAX_FIELD:
            issue('INVALID_TEXT', path)
            return
        raw = value.lstrip()
        if raw.startswith(('{', '[')):
            try:
                obj = decode(value)
            except json.JSONDecodeError:
                # Human annotations such as {待核} or [图片] are ordinary text.
                # Do not pass malformed serialized objects or escaped keys through.
                label = re.fullmatch(r'\{\s*"([\w -]{1,64})"\s*\}\s*', raw)
                if (_CREDENTIAL.search(raw) or '\\u' in raw
                        or (label and label.group(1).strip().lower() in ('key', 'auth', 'pwd'))
                        or (not label and raw[1:].lstrip().startswith(('"', '{', '[')))):
                    issue('INVALID_TEXT', path)
                    return
            except (ValueError, RecursionError, OverflowError):
                # In particular, duplicate keys and size limits never fall back.
                issue('INVALID_JSON_OR_LIMIT', path)
                return
            else:
                if envelope and isinstance(obj, dict) and 'content' in obj:
                    add_text(obj['content'], path)
                    return
                if not _safe_literal(obj):
                    issue('INVALID_TEXT', path)
                    return
        if (len(value) > text_left or re.search(r'[\x00\ud800-\udfff]', value)
                or _PRIVATE.search(value)):
            issue('INVALID_TEXT', path)
            return
        if not value.strip():
            issue('EMPTY_TEXT', path)
            return
        if value:
            lines.append(value)
            text_left -= len(value) + 1

    def visit(kind, content, path, depth):
        nonlocal remaining
        if depth > _MAX_DEPTH:
            issue('DEPTH_LIMIT', path)
            return
        # Text is terminal, even when the user pasted a JSON payload.
        if kind == 'text' and isinstance(content, str):
            add_text(content, path, envelope=True)
            return
        try:
            obj = decode(content)
            # Some records retain the message envelope inside the typed body.
            if isinstance(obj, dict) and kind in _COMPOUND:
                for field in (('note', 'info') if kind == 'note' else (kind,)):
                    if isinstance(obj, dict) and field in obj:
                        obj = decode(obj[field])
                        path += '.' + field
            elif isinstance(obj, dict) and kind in obj:
                obj = decode(obj[kind])
                path += '.' + kind
        except (ValueError, RecursionError, OverflowError):
            issue('INVALID_JSON_OR_LIMIT', path)
            return
        if kind == 'text':
            add_text(obj.get('content') if isinstance(obj, dict) else obj, path)
            return
        if kind in _MEDIA:
            metadata = media_metadata(kind, obj, path) if isinstance(obj, dict) else None
            if metadata is None:
                issue('INVALID_MEDIA', path)
            else:
                media.append(metadata)
            return
        if isinstance(obj, dict):
            field = 'items' if 'items' in obj else 'item'
            obj = obj.get(field)
            path += '.' + field
        if not isinstance(obj, list) or not obj:
            issue('INVALID_ITEMS', path)
            return
        for index, child in enumerate(obj):
            if remaining == 0:
                issue('ITEM_LIMIT', path)
                return
            remaining -= 1
            child_path = '{}[{}]'.format(path, index)
            if not isinstance(child, dict) or 'content' not in child:
                issue('INVALID_ITEM', child_path)
                continue
            subtype = _kind(child.get('msg_type', child.get('type')))
            if 'type' in child and subtype != _kind(child['type']):
                issue('CONFLICTING_TYPE', child_path)
            elif subtype in _COMPOUND or subtype in _MEDIA or subtype == 'text':
                visit(subtype, child['content'], child_path + '.content', depth + 1)
            else:
                issue('UNSUPPORTED_ITEM', child_path)

    field = 'info' if root == 'note' and 'info' in message else root
    visit(root, message.get(field), field, 0)
    result['text'] = '\n'.join(lines)
    return result
