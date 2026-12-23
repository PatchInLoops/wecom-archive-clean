"""Host-side bridge for an approved archive provider. No plugin loader or live CLI."""
import hashlib
import os
import sqlite3
import tempfile
import time
from collections import Counter
from contextlib import closing
from pathlib import Path

from archive import (HEX, Invalid, digest, encode, file_sha, fileids, media_id, media_specs, number,
                     parse, parts_for, private_dir, recall_target, require, save,
                     sync_directory, token, validate_message)


def _recheck(provider):
    if hasattr(provider, 'recheck'):
        require(provider.recheck() is True, 'SCOPE_UNCERTAIN')


def connect(folder, provider):
    private_dir(folder)
    require(token(provider.corp) and token(provider.scope), 'PROVIDER_BINDING')
    dbfile = folder / 'raw.sqlite'
    require(not dbfile.is_symlink(), 'UNSAFE_DATABASE')
    db = sqlite3.connect(str(dbfile), isolation_level=None)
    try:
        db.executescript("""
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS progress(singleton INTEGER PRIMARY KEY,corp TEXT,scope TEXT,seq INTEGER);
        CREATE TABLE IF NOT EXISTS messages(corp TEXT,msgid TEXT,seq INTEGER UNIQUE,roomid TEXT,
                    msgtime INTEGER,payload TEXT,PRIMARY KEY(corp,msgid));
        CREATE TABLE IF NOT EXISTS media(id TEXT PRIMARY KEY,corp TEXT,msgid TEXT,fileid TEXT,
                    status TEXT,sha256 TEXT);
        CREATE TABLE IF NOT EXISTS media_attempts(id TEXT PRIMARY KEY,attempts INTEGER,
                    reason TEXT,next_try INTEGER,consecutive INTEGER);
        """)
        db.execute('INSERT OR IGNORE INTO progress VALUES(1,?,?,0)', (provider.corp, provider.scope))
        require(db.execute('SELECT corp,scope FROM progress').fetchall() ==
                [(provider.corp, provider.scope)], 'PROVIDER_MISMATCH')
        return db
    except Exception:
        db.close()
        raise


def _permitted(db, provider, message):
    # Hybrids and malformed targets must qualify through their own authorized channel.
    target = recall_target(message) if message.get('msgtype') == 'revoke' else None
    known = target is not None and db.execute(
        'SELECT 1 FROM messages WHERE corp=? AND msgid=?', (provider.corp, target)).fetchone() is not None
    if target is not None and hasattr(provider, 'permitted_recall'):
        allowed = provider.permitted_recall(message, known)
    else:
        allowed = provider.permitted(message)
    require(type(allowed) is bool, 'SCOPE_UNCERTAIN')
    require(allowed or not known, 'RECALL_OUT_OF_SCOPE')
    return allowed


def _receive_page(db, provider, limit):
    """Validate, filter and register one page inside the caller's transaction."""
    cursor = db.execute('SELECT seq FROM progress').fetchone()[0]
    page = provider.page(cursor, limit)
    require(isinstance(page, list) and len(page) <= limit, 'PAGE')
    taken = replayed = 0
    for envelope in page:
        seq, mid = envelope['seq'], envelope['msgid']
        require(number(seq) and seq > cursor and token(mid), 'PAGE_ORDER')
        message = provider.decrypt(envelope)
        require(isinstance(message, dict), 'DECRYPT')
        room, ts = message.get('roomid',''), message.get('msgtime',0)
        validate_message(provider.corp, mid, seq, room, ts, message)
        allowed = _permitted(db, provider, message)
        prior = db.execute('SELECT seq,roomid,msgtime,payload FROM messages WHERE corp=? AND msgid=?',
                           (provider.corp, mid)).fetchone()
        if prior is not None:
            # Preserve the first sequence, its attachment paths and all review references.
            old_seq, old_room, old_time, payload = prior
            require(old_seq < seq and old_room == room and old_time == ts and
                    encode(parse(payload)) == encode(message), 'MESSAGE_CONFLICT')
            require(allowed, 'SCOPE_UNCERTAIN')
            replayed += 1
        elif allowed:
            db.execute('INSERT INTO messages VALUES(?,?,?,?,?,?)',
                       (provider.corp, mid, seq, room, ts, encode(message).decode()))
            for fid in dict.fromkeys(fileids(message)):
                ident = media_id(provider.corp, mid, fid)
                db.execute("INSERT INTO media VALUES(?,?,?,?,'pending',NULL)",
                           (ident, provider.corp, mid, fid))
            taken += 1
        cursor = seq
    db.execute('UPDATE progress SET seq=?', (cursor,))
    return dict(seq=cursor, received=len(page), included=taken, replayed=replayed,
                excluded=len(page)-taken-replayed)


def _pull_pages(folder, provider, pages, limit, first_match):
    """Keep the initial skipped prefix provisional until a permitted page commits."""
    require(number(limit) and limit > 0, 'PAGE_LIMIT')
    require(type(first_match) is bool, 'FIRST_MATCH_FLAG')
    report = dict(pages=0, received=0, included=0, excluded=0, replayed=0, empty_page=False)
    with closing(connect(Path(folder), provider)) as db:
        db.execute('BEGIN IMMEDIATE')
        waiting = first_match and not db.execute('SELECT 1 FROM messages LIMIT 1').fetchone()
        for _ in range(pages):
            if not db.in_transaction:
                db.execute('BEGIN IMMEDIATE')
            page = _receive_page(db, provider, limit)
            report['pages'] += 1
            report['seq'] = page['seq']
            for key in ('received', 'included', 'excluded', 'replayed'):
                report[key] += page[key]
            report['empty_page'] = page['received'] == 0
            if waiting and not page['included']:
                require(not report['empty_page'], 'FIRST_MATCH_REQUIRED')
                continue
            waiting = False
            _recheck(provider)
            db.commit()
            if report['empty_page']:
                break
        # Closing the connection rolls back any uncommitted prefix on error or exhaustion.
        require(not waiting, 'FIRST_MATCH_BUDGET')
    return report


def pull_one(folder, provider, limit=100):
    """Fetch one page. Use collect_once(first_match=True) for first-use scope validation."""
    return _pull_pages(folder, provider, 1, limit, False)


def backfill(folder, provider, *, after=0, limit=100):
    """Scan one slice of stored messages after a parser upgrade, without moving the source cursor."""
    require(number(after) and number(limit) and limit > 0, 'BACKFILL_RANGE')
    _recheck(provider)
    with closing(connect(Path(folder), provider)) as db:
        db.execute('BEGIN IMMEDIATE')
        registered = issues = scanned = 0
        rows = db.execute('''SELECT corp,msgid,seq,roomid,msgtime,payload FROM messages
                             WHERE seq>? ORDER BY seq LIMIT ?''', (after, limit))
        for corp, mid, seq, room, ts, raw in rows:
            require(corp == provider.corp, 'TENANT')
            message = parse(raw)
            validate_message(corp, mid, seq, room, ts, message)
            require(_permitted(db, provider, message), 'SCOPE_UNCERTAIN')
            parts = parts_for(message)
            issues += len(parts['issues'])
            for part in parts['media']:
                fid = part['sdkfileid']
                ident = media_id(corp, mid, fid)
                old = db.execute('SELECT corp,msgid,fileid FROM media WHERE id=?', (ident,)).fetchone()
                if old is None:
                    db.execute("INSERT INTO media VALUES(?,?,?,?,'pending',NULL)", (ident, corp, mid, fid))
                    registered += 1
                else:
                    require(old == (corp, mid, fid), 'MEDIA_MESSAGE_MISMATCH')
            after = seq
            scanned += 1
        db.commit()
        return dict(after=after, scanned=scanned, registered=registered, issues=issues)


_TERMINAL = {'SDK_MEDIA_10010', 'MEDIA_LOCAL_SIZE_LIMIT', 'MEDIA_METADATA_CONFLICT'}
_CORRUPT = {'MEDIA_SIZE_MISMATCH', 'MEDIA_MD5_MISMATCH', 'MEDIA_INCOMPLETE'}
_FAILURES = _TERMINAL | _CORRUPT | {'MEDIA_NO_PROGRESS', 'MEDIA_IO_FAILED'}


def _download(provider, fid, parts, path, stream, max_bytes):
    # Compare all occurrences of a shared file ID, including metadata absent on some of them.
    lengths, sums = media_specs(parts)
    require(not lengths or max(lengths) <= max_bytes, 'MEDIA_SIZE')
    size, sha = 0, hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False) if sums else None
    try:
        for chunk in provider.chunks(fid):
            require(isinstance(chunk, bytes) and chunk, 'MEDIA_NO_PROGRESS')
            size += len(chunk)
            require(size <= max_bytes, 'MEDIA_SIZE')
            stream.write(chunk)
            sha.update(chunk)
            if md5:
                md5.update(chunk)
        require(size > 0, 'MEDIA_NO_PROGRESS')
        require(not lengths or size in lengths, 'MEDIA_SIZE_MISMATCH')
        require(not md5 or md5.hexdigest() in sums, 'MEDIA_MD5_MISMATCH')
        stream.flush()
        os.fsync(stream.fileno())
        require(provider.verify(fid, path) is True, 'MEDIA_INCOMPLETE')
    except Exception as exc:
        # Never persist or print exception text from a transport or SDK.
        if isinstance(exc, Invalid) and str(exc) in _FAILURES | {'SCOPE_UNCERTAIN', 'MEDIA_SIZE'}:
            raise
        raise Invalid('MEDIA_IO_FAILED') from None
    return sha.hexdigest()


def get_one_media(folder, provider, ident, max_bytes):
    """Low-level single attempt, raising on error. Use collect_once for durable retry scheduling."""
    root = Path(folder)
    require(number(max_bytes) and max_bytes > 0, 'SIZE_LIMIT')
    with closing(connect(root, provider)) as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("""SELECT a.corp,a.msgid,a.fileid,m.payload,m.seq,m.roomid,m.msgtime
                            FROM media a JOIN messages m ON a.corp=m.corp AND a.msgid=m.msgid
                            WHERE a.id=? AND a.status='pending'""", (ident,)).fetchone()
        require(row is not None, 'NOT_PENDING')
        corp, mid, fid, raw, seq, room, ts = row
        require(corp == provider.corp and ident == media_id(corp, mid, fid), 'MEDIA_MESSAGE_MISMATCH')
        message = parse(raw)
        validate_message(corp, mid, seq, room, ts, message)
        require(provider.permitted(message) is True, 'SCOPE_UNCERTAIN')
        parts = [p for p in parts_for(message)['media'] if p['sdkfileid'] == fid]
        require(parts, 'MEDIA_MESSAGE_MISMATCH')
        out = root/'published'
        private_dir(out)
        private_dir(out/'media')
        fd, tmp = tempfile.mkstemp(dir=root)
        try:
            with os.fdopen(fd, 'wb') as f:
                sha = _download(provider, fid, parts, Path(tmp), f, max_bytes)
            require(file_sha(Path(tmp)) == sha, 'MEDIA_CHANGED')
            target = out/'media'/ident
            require(not target.is_symlink() and (not target.exists() or file_sha(target) == sha), 'MEDIA_CONFLICT')
            if not target.exists():
                os.replace(tmp, target)
            # Never mark a freshly renamed object done before the name is durable.
            for folder in (target.parent, out, root):
                sync_directory(folder)
            db.execute("UPDATE media SET status='done',sha256=? WHERE id=?", (sha, ident))
            db.execute('DELETE FROM media_attempts WHERE id=?', (ident,))
            db.commit()
        finally:
            Path(tmp).unlink(missing_ok=True)


def _record_failure(db, ident, code):
    db.execute('BEGIN IMMEDIATE')
    last = db.execute('SELECT attempts,reason,consecutive FROM media_attempts WHERE id=?',
                      (ident,)).fetchone()
    attempts, previous, count = last or (0, None, 0)
    repeat = previous == code or (code in _CORRUPT and previous in _CORRUPT)
    count = count + 1 if repeat else 1
    terminal = code in _TERMINAL or (count >= 3 and code in _CORRUPT | {'MEDIA_NO_PROGRESS'})
    next_try = 0 if terminal else int(time.time()) + min(3600, 30 * 2**min(attempts, 7))
    db.execute('INSERT OR REPLACE INTO media_attempts VALUES(?,?,?,?,?)',
               (ident, attempts + 1, code, next_try, count))
    if terminal:
        db.execute("UPDATE media SET status='failed' WHERE id=? AND status='pending'", (ident,))
    db.commit()


def collect_once(folder, provider, *, max_bytes, pages=1, limit=100, media_limit=20,
                 first_match=False):
    """Bound message and media work. A first-match failure never publishes a snapshot."""
    require(number(max_bytes) and max_bytes > 0, 'SIZE_LIMIT')
    require(number(pages) and pages > 0 and number(media_limit), 'BUDGET')
    report = _pull_pages(folder, provider, pages, limit, first_match)
    errors = Counter()
    with closing(connect(Path(folder), provider)) as db:
        due = db.execute("""SELECT m.id FROM media m LEFT JOIN media_attempts a ON m.id=a.id
                            WHERE m.status='pending' AND COALESCE(a.next_try,0)<=?
                            ORDER BY COALESCE(a.next_try,0),m.rowid LIMIT ?""",
                         (int(time.time()), media_limit)).fetchall()
        for ident, in due:
            try:
                get_one_media(folder, provider, ident, max_bytes)
            except Invalid as exc:
                code = 'MEDIA_LOCAL_SIZE_LIMIT' if str(exc) == 'MEDIA_SIZE' else str(exc)
                if code not in _FAILURES:
                    raise
                _record_failure(db, ident, code)
                errors[code] += 1
        counts = dict(db.execute('SELECT status,count(*) FROM media GROUP BY status'))
        now = int(time.time())
        deferred, earliest = db.execute("""
            SELECT COUNT(*),MIN(a.next_try) FROM media m JOIN media_attempts a ON m.id=a.id
            WHERE m.status='pending' AND a.next_try>?""", (now,)).fetchone()
    publish(folder, provider)
    pending = counts.get('pending', 0)
    report.update(attempted=len(due), completed=len(due)-sum(errors.values()),
                  pending=pending, due=pending-deferred, deferred=deferred,
                  next_retry_seconds=earliest-now if deferred else None,
                  failed=counts.get('failed', 0), errors=dict(errors))
    return report


def publish(folder, provider):
    """Single publisher. Use a consistent SQLite copy and publish its pointer last."""
    _recheck(provider)
    root, out = Path(folder), Path(folder)/'published'
    with closing(connect(root, provider)) as db:
        private_dir(out)
        private_dir(out/'db')
        # Never reopen a previous worker's partial SQLite target or journal.
        with tempfile.TemporaryDirectory(prefix='.snapshot-', dir=root) as staging:
            tmp = Path(staging)/'snapshot.db'
            tmp.touch(mode=0o600, exist_ok=False)
            with closing(sqlite3.connect(str(tmp))) as copy:
                db.backup(copy)
                require(copy.execute('PRAGMA quick_check').fetchall() == [('ok',)], 'BACKUP')
                seq = copy.execute('SELECT seq FROM progress').fetchone()[0]
                completed = copy.execute("SELECT id,sha256 FROM media WHERE status='done' ORDER BY id").fetchall()
            # An immutable reader must not depend on an omitted sidecar.
            for suffix in ('-wal', '-journal'):
                sidecar = tmp.with_name(tmp.name + suffix)
                require(not sidecar.exists() or sidecar.stat().st_size == 0, 'BACKUP')
            with tmp.open('rb+') as stream:
                os.fsync(stream.fileno())
            sha = file_sha(tmp)
            name = 'db/'+sha+'.db'
            dest = out/name
            require(not dest.is_symlink() and (not dest.exists() or file_sha(dest) == sha), 'CORRUPT_OBJECT')
            if not dest.exists():
                os.replace(tmp, dest)
        files = [dict(path=name, sha256=sha, size=dest.stat().st_size)]
        for ident, checksum in completed:
            require(HEX.fullmatch(ident) and HEX.fullmatch(checksum), 'MEDIA_CHANGED')
            path = out/'media'/ident
            require(not path.is_symlink() and not path.parent.is_symlink() and
                    file_sha(path) == checksum, 'MEDIA_CHANGED')
            files.append(dict(path='media/'+ident, size=path.stat().st_size, sha256=checksum))
        doc = dict(schema=1, database=name, seq=seq, files=files, corp=provider.corp,
                   scope_sha256=digest(provider.scope))
        doc['generation'] = digest(doc)
        # Flush newly installed objects before committing the sole mutable pointer.
        sync_directory(out/'db')
        if completed:
            sync_directory(out/'media')
        sync_directory(out)
        sync_directory(root)
        _recheck(provider)
        save(out/'current.json', doc)
        sync_directory(out)
        return out
