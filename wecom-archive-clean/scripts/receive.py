"""Copy one authorized, immutable v1 export from a local mount into a private cache."""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from archive import (Invalid, digest, file_sha, parse, private_dir, read_snapshot,
                     recall_target, require, save, sync_directory)
from clean import channel, profile
from locks import exclusive


def _advance(previous, current):
    _, old_seq, old_messages, old_media = previous
    _, seq, messages, media = current
    require(seq >= old_seq, 'CURSOR_REGRESSION')
    require(old_messages.keys() <= messages.keys(), 'SOURCE_SHRANK')
    for mid, row in old_messages.items():
        require(digest(row) == digest(messages[mid]), 'MESSAGE_CONFLICT')
        for ident, sha in old_media[mid].items():
            require(ident in media[mid] and (sha is None or sha == media[mid][ident]),
                    'MEDIA_REGRESSION')


def _copy(source, target, entry):
    """Paths and source hashes were checked by read_snapshot. Never link the source."""
    size, sha = entry['size'], entry['sha256']
    require(not source.parent.is_symlink() and not source.is_symlink() and source.is_file(),
            'SOURCE_PATH')
    require(not target.is_symlink(), 'CACHE_PATH')
    if target.exists():
        require(target.is_file() and target.stat().st_nlink == 1 and
                not target.samefile(source) and target.stat().st_size == size and
                file_sha(target) == sha, 'CACHE_CONFLICT')
        return False
    fd, name = tempfile.mkstemp(dir=target.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, 'wb') as output, source.open('rb') as src:
            left = size
            while left:
                block = src.read(min(left, 1024 * 1024))
                require(block, 'SHORT_READ')
                output.write(block)
                left -= len(block)
            require(not src.read(1), 'SIZE_CHANGED')
            output.flush()
            os.fsync(output.fileno())
        require(tmp.stat().st_size == size and file_sha(tmp) == sha, 'CACHE_CHECKSUM')
        require(not target.is_symlink() and not target.exists(), 'CACHE_CONFLICT')
        os.replace(tmp, target)
        return True
    finally:
        tmp.unlink(missing_ok=True)


def _partition(cfg, messages):
    if cfg.get('all_api'):
        return
    selected = {mid for mid, (_, m) in messages.items() if channel(m, cfg) is not None}
    for mid, (_, m) in messages.items():
        # An otherwise unidentified recall can refer to an authorized original.
        require(mid in selected or (m.get('msgtype') == 'revoke' and recall_target(m) in selected),
                'OUTSIDE_PARTITION')


def receive(config, snapshot, dest, check=None):
    """Single writer, trusted parents, fixed source. Legacy unbound exports are excluded."""
    config, snapshot, dest = map(Path, (config, snapshot, dest))
    left, right = snapshot.resolve(), dest.resolve()
    require(left != right and left not in right.parents and right not in left.parents,
            'SEPARATE_ROOTS')
    cfg = parse(config.read_bytes())
    profile(cfg)
    identity = cfg['corp'], cfg['scope']
    private_dir(dest)
    with exclusive(dest/'.receiving', 'CACHE_BUSY') as lock:
        current = read_snapshot(snapshot, *identity)
        _partition(cfg, current[2])
        gen, seq = current[:2]
        pointer = snapshot / 'current.json'
        raw = pointer.read_bytes()
        doc = parse(raw)
        require(doc.pop('generation') == gen and digest(doc) == gen, 'SNAPSHOT_CHANGED')
        doc['generation'] = gen

        # A failed first transfer can leave objects but no current.json.
        binding = dest / '.binding'
        require(not binding.is_symlink(), 'CACHE_PATH')
        if binding.exists():
            require(binding.is_file() and parse(binding.read_bytes()) == digest(identity),
                    'CACHE_BINDING')
        else:
            require(all(p == lock for p in dest.iterdir()), 'FRESH_CACHE_REQUIRED')
            save(binding, digest(identity))
        local = dest / 'current.json'
        require(not local.is_symlink(), 'CACHE_PATH')
        if local.exists():
            _advance(read_snapshot(dest, *identity), current)
        for sub in ('db', 'media'):
            private_dir(dest / sub)
        copied = total = 0
        for entry in doc['files']:
            if check:
                check()
            name = entry['path']
            if _copy(snapshot / name, dest / name, entry):
                copied += 1
                total += entry['size']
        for folder in (dest/'db', dest/'media', dest):
            sync_directory(folder)
        require(pointer.read_bytes() == raw, 'SNAPSHOT_CHANGED')
        if check:
            check()
        save(local, doc)
        sync_directory(dest)
        return dict(generation=gen, source_seq=seq, copied=copied, copied_bytes=total,
                    reused=len(doc['files']) - copied)


def main():
    parser = argparse.ArgumentParser(description='Receive one approved, local v1 export.')
    for flag in ('config', 'snapshot', 'dest'):
        parser.add_argument('--' + flag, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(receive(**vars(args)), sort_keys=True))
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc, Invalid) else type(exc).__name__
        print(json.dumps(dict(blocked=code, current_result=False)), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
