"""Local snapshot contract. Python 3.9+. No SDK, tokens or network client here."""
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from wecom_parts import media_metadata, parse_message

COMPOUND = ('mixed', 'chatrecord', 'note')
MEDIA = ('image', 'voice', 'video', 'file', 'emotion', 'meeting_voice_call', 'voip_doc_share')
HEX = re.compile(r'[a-f0-9]{64}')
MAX_SEQ = 2**63 - 1


class Invalid(ValueError):
    pass


def require(ok, code):
    if not ok:
        raise Invalid(code)


def token(x):
    return isinstance(x, str) and bool(x.strip()) and '\0' not in x


def is_recall(message):
    return (message.get('msgtype') == 'revoke' or message.get('action') == 'recall'
            or 'revoke' in message)


def recall_target(message):
    """Only return an explicit usable target. Ambiguous events stay in the sealed ledger."""
    body = message.get('revoke')
    target = body.get('pre_msgid') if isinstance(body, dict) else None
    if not token(target) or target == message.get('msgid'):
        return None
    try:
        target.encode('utf-8')  # JSON escapes can contain lone surrogates unbindable by SQLite.
    except UnicodeEncodeError:
        return None
    return target


def number(x):
    return type(x) is int and 0 <= x <= MAX_SEQ


def unique(pairs):
    doc = {}
    for k, value in pairs:
        require(k not in doc, 'DUPLICATE_JSON_KEY')
        doc[k] = value
    return doc


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda k: require(False, 'INVALID_NUMBER'))


def encode(x):
    # Wire format also used by the manifest publisher.
    return json.dumps(x, sort_keys=True, allow_nan=False).encode()


def digest(x):
    return hashlib.sha256(encode(x)).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with path.open('rb') as src:
        for chunk in iter(lambda: src.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def private_dir(root):
    # Parent is provisioned by the operator. Never follow a symlink for output.
    require(not root.is_symlink(), 'UNSAFE_DIRECTORY')
    root.mkdir(mode=0o700, exist_ok=True)
    require(root.is_dir(), 'NOT_DIRECTORY')
    if os.name == 'posix':
        st = root.stat()
        require(st.st_uid == os.getuid() and not st.st_mode & 0o077, 'PRIVATE_DIRECTORY_REQUIRED')


def sync_directory(path):
    """Order publication on local POSIX filesystems. Python lacks a Windows directory flush."""
    if os.name != 'posix':
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, doc):
    require(not path.is_symlink(), 'UNSAFE_DESTINATION')
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(encode(doc))
            out.flush()
            os.fsync(out.fileno())
        require(parse(Path(tmp).read_bytes()) == doc, 'READBACK')
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def parts_for(message):
    """Only decode typed protocol fields. Never promote pasted JSON to a download."""
    result = dict(text='', fragments=[], media=[], issues=[])
    if is_recall(message):
        # A contradictory type must never turn an event into a text or media source.
        return result
    kind = message.get('msgtype')
    if kind in COMPOUND:
        return parse_message(message)
    if kind in MEDIA:
        body = message.get(kind)
        meta = media_metadata(kind, body, kind) if isinstance(body, dict) else None
        if meta:
            result['media'].append(meta)
        else:
            result['issues'].append('INVALID_MEDIA@' + kind)
    elif kind == 'text':
        body = message.get('text')
        content = body.get('content') if isinstance(body, dict) else None
        if token(content):
            result.update(text=content, fragments=[content])
        else:
            result['issues'].append('INVALID_TEXT@text')
    elif kind != 'revoke':
        result['issues'].append('UNSUPPORTED_TYPE')
    return result


def fileids(message):
    return (item['sdkfileid'] for item in parts_for(message)['media'])


def media_specs(items):
    sizes = {item[k] for item in items for k in ('filesize', 'imagesize', 'voice_size') if k in item}
    sums = {item['md5sum'].lower() for item in items if 'md5sum' in item}
    require(len(sizes) <= 1 and len(sums) <= 1, 'MEDIA_METADATA_CONFLICT')
    return sizes, sums


def check_received(path, items):
    sizes, sums = media_specs(items)
    size = path.stat().st_size
    require(size > 0 and (not sizes or size in sizes), 'MEDIA_SIZE_MISMATCH')
    if sums:
        h = hashlib.md5(usedforsecurity=False)
        with path.open('rb') as data:
            for block in iter(lambda: data.read(1 << 20), b''):
                h.update(block)
        require(h.hexdigest() in sums, 'MEDIA_MD5_MISMATCH')


def media_id(corp, mid, fid):
    return hashlib.sha256('\0'.join((corp, mid, fid)).encode()).hexdigest()


def validate_message(corp, mid, seq, room, stamp, m):
    require(token(corp) and token(mid) and number(seq) and seq > 0 and
            number(stamp) and isinstance(room, str) and isinstance(m, dict), 'SCHEMA')
    require(m.get('msgid') == mid and m.get('roomid', '') == room and
            number(m.get('msgtime', 0)) and m.get('msgtime', 0) == stamp and
            all(m[k] == corp for k in ('corp', 'corpid', 'corp_id') if k in m), 'IDENTITY')
    # Source identity errors still abort the page. A bad recall target is an
    # event-level conflict for clean.recall_index, not a corrupt source identity.


def read_snapshot(root, expected_corp, scope, legacy=False):
    """Read only an enterprise-approved, immutable export, never a working database."""
    pointer = root / 'current.json'
    require(not root.is_symlink() and not pointer.is_symlink() and pointer.is_file()
            and pointer.stat().st_size <= 64 * 1024**2, 'MANIFEST_PATH')
    raw = pointer.read_bytes()
    doc = parse(raw)
    require(isinstance(doc, dict) and type(doc.get('schema')) is int and doc['schema'] == 1
            and number(doc.get('seq')) and isinstance(doc.get('files'), list), 'MANIFEST')
    gen = doc.pop('generation')
    require(digest(doc) == gen, 'GENERATION')
    require(doc.get('corp') == expected_corp or
            (legacy is True and 'corp' not in doc and 'scope_sha256' not in doc), 'TENANT')
    require(doc.get('scope_sha256') == digest(scope) or
            (legacy is True and 'scope_sha256' not in doc), 'SCOPE_BINDING')
    entries = {}
    for e in doc['files']:
        name = e['path']
        require(isinstance(name, str) and name not in entries and
                re.fullmatch(r'(?:db/[a-f0-9]{64}\.db|media/[a-f0-9]{64})', name)
                and number(e['size']) and HEX.fullmatch(e['sha256']), 'UNSAFE_ENTRY')
        item = root / name
        require(not item.parent.is_symlink() and not item.is_symlink() and item.is_file()
                and item.stat().st_size == e['size'] and file_sha(item) == e['sha256'], 'CHECKSUM')
        entries[name] = e['sha256']
    name = doc['database']
    require(name in entries and name == 'db/'+entries[name]+'.db', 'DATABASE_NAME')
    source = (root / name).resolve()
    messages, media, used = {}, {}, {name}
    with closing(sqlite3.connect(source.as_uri()+'?mode=ro&immutable=1', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        tables = db.execute("SELECT name,sql FROM sqlite_master WHERE type='table' AND name IN ('messages','media')").fetchall()
        require(len(tables) == 2 and all(s.lstrip().upper().startswith('CREATE TABLE') for _,s in tables), 'TABLES')
        require(db.execute('PRAGMA quick_check').fetchall() == [('ok',)], 'SQLITE_CHECK')
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='progress'").fetchone():
            require(db.execute('SELECT corp,scope,seq FROM progress').fetchall() ==
                    [(expected_corp, scope, doc['seq'])], 'DATABASE_BINDING')
        seen_seq = set()
        for corp, mid, seq, room, stamp, payload in db.execute(
                'SELECT corp,msgid,seq,roomid,msgtime,payload FROM messages ORDER BY seq'):
            require(corp == expected_corp, 'TENANT')
            m = parse(payload)
            validate_message(corp, mid, seq, room, stamp, m)
            require(mid not in messages and seq not in seen_seq and seq <= doc['seq'], 'DUPLICATE_OR_CURSOR')
            seen_seq.add(seq)
            messages[mid] = (seq, m)
            media[mid] = {}
        require(messages or 'corp' in doc, 'UNIDENTIFIED_EMPTY_SOURCE')
        seen_media = set()
        expected = {}
        for mid, (_, message) in messages.items():
            expected[mid] = {}
            for item in parts_for(message)['media']:
                key = media_id(expected_corp, mid, item['sdkfileid'])
                expected[mid].setdefault(key, []).append(item)
        has_fid = any(row[1] == 'fileid' for row in db.execute('PRAGMA table_info(media)'))
        query = 'SELECT id,corp,msgid,status,sha256,' + ('fileid' if has_fid else 'NULL') + ' FROM media'
        for ident, corp, mid, status, sha, fid in db.execute(query):
            require(corp == expected_corp and mid in messages and HEX.fullmatch(ident)
                    and ident not in seen_media and token(status), 'UNBOUND_MEDIA')
            seen_media.add(ident)
            require(ident in expected[mid] and (not has_fid or (token(fid) and ident == media_id(corp, mid, fid))),
                    'MEDIA_MESSAGE_MISMATCH')
            path = 'media/'+ident
            if status == 'done':
                require(path in entries and sha == entries[path], 'MEDIA_CHECKSUM')
                check_received(root/path, expected[mid][ident])
                used.add(path)
                media[mid][ident] = sha
            else:
                require(path not in entries, 'UNCOMMITTED_MEDIA')
                media[mid][ident] = None
        require(set(entries) == used, 'ORPHAN_FILE')
    require(pointer.read_bytes() == raw and file_sha(source) == entries[name], 'SNAPSHOT_CHANGED')
    return gen, doc['seq'], messages, media
