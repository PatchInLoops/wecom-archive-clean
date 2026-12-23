"""Disposable, offline transfer checks."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import receive
from archive import Invalid, digest, media_id, parse, save
from bridge import get_one_media, publish, pull_one
from clean import run
from demo import Fictional, event, profile


class ReceiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.raw = self.root / 'service'
        self.cfg = self.root / 'profile.json'
        self.dest = self.root / 'cache'
        self.current = self.dest / 'current.json'
        save(self.cfg, profile())
        self.provider = Fictional([event(1, kind='file', value={'sdkfileid': 'first'})])
        pull_one(self.raw, self.provider)
        self.src = publish(self.raw, self.provider)
        self.pointer = self.src / 'current.json'

    def copy(self):
        return receive.receive(self.cfg, self.src, self.dest)

    def late(self):
        ident = media_id(self.provider.corp, 'msg-1', 'first')
        get_one_media(self.raw, self.provider, ident, 1024)
        publish(self.raw, self.provider)
        return 'media/' + ident

    def test_receive_reuse_no_extra_files_or_hardlinks(self):
        (self.src / 'extra').write_bytes(b'never copy')
        media = self.late()
        report = self.copy()
        self.assertEqual(report['copied'], 2)
        self.assertFalse((self.dest / 'extra').exists())
        self.assertFalse((self.src / media).samefile(self.dest / media))
        self.assertEqual(self.copy()['reused'], 2)
        self.assertEqual(self.copy()['copied_bytes'], 0)
        self.pointer.unlink()
        result = run(self.cfg, self.dest, self.root / 'state')
        self.assertEqual(result['generation'], report['generation'])
        self.assertEqual(result['statuses'], {'read_media': 1})

    def test_mislabeled_snapshot_and_revoked_access(self):
        save(self.cfg, dict(profile(), rooms=['different']))
        with self.assertRaisesRegex(Invalid, 'OUTSIDE_PARTITION'):
            self.copy()
        self.assertFalse((self.dest/'db').exists())
        save(self.cfg, profile())
        def denied():
            raise Invalid('REVOKED')
        with self.assertRaisesRegex(Invalid, 'REVOKED'):
            receive.receive(self.cfg, self.src, self.dest, check=denied)
        self.assertFalse(self.current.exists())
        self.assertFalse(list((self.dest/'db').iterdir()))

    def test_same_cursor_late_and_regression(self):
        old = self.pointer.read_bytes()
        before = self.copy()
        self.late()
        after = self.copy()
        self.assertEqual(before['source_seq'], after['source_seq'])
        self.assertNotEqual(before['generation'], after['generation'])
        self.pointer.write_bytes(old)
        with self.assertRaisesRegex(Invalid, 'MEDIA_REGRESSION'):
            self.copy()
        self.assertEqual(parse(self.current.read_bytes())['generation'], after['generation'])

    def test_older_cursor_and_changed_old_message(self):
        old = self.pointer.read_bytes()
        self.provider.events.append(event(2))
        pull_one(self.raw, self.provider)
        publish(self.raw, self.provider)
        self.copy()
        self.pointer.write_bytes(old)
        with self.assertRaisesRegex(Invalid, 'CURSOR_REGRESSION'):
            self.copy()
        other = self.root / 'different'
        p = Fictional([event(1, text='rewritten'), event(2)])
        pull_one(other, p)
        self.src = publish(other, p)
        with self.assertRaisesRegex(Invalid, 'MESSAGE_CONFLICT'):
            self.copy()

    def test_changed_source_during_copy(self):
        self.copy()
        old = self.current.read_bytes()
        self.late()
        original = receive._copy
        def switch(*args):
            result = original(*args)
            self.pointer.write_bytes(old)
            return result
        with patch.object(receive, '_copy', side_effect=switch):
            with self.assertRaisesRegex(Invalid, 'SNAPSHOT_CHANGED'):
                self.copy()
        self.assertEqual(self.current.read_bytes(), old)

    def test_conflicting_object_and_scope_cannot_replace_pointer(self):
        self.copy()
        old = self.current.read_bytes()
        name = self.late()
        (self.dest / name).write_bytes(b'wrong')
        with self.assertRaisesRegex(Invalid, 'CACHE_CONFLICT'):
            self.copy()
        self.assertEqual((self.dest / name).read_bytes(), b'wrong')
        other = self.root / 'another'
        self.provider.scope = 'another-scope'
        save(self.cfg, dict(profile(), scope=self.provider.scope))
        pull_one(other, self.provider)
        self.src = publish(other, self.provider)
        with self.assertRaisesRegex(Invalid, 'CACHE_BINDING'):
            self.copy()
        self.assertEqual(self.current.read_bytes(), old)

    def test_traversal_nested_or_unbound_refused(self):
        with self.assertRaisesRegex(Invalid, 'SEPARATE_ROOTS'):
            receive.receive(self.cfg, self.src, self.src / 'child')
        doc = parse(self.pointer.read_bytes())
        doc.pop('generation')
        doc['files'][0]['path'] = '../outside'
        save(self.pointer, dict(doc, generation=digest(doc)))
        with self.assertRaisesRegex(Invalid, 'UNSAFE_ENTRY'):
            self.copy()
        save(self.cfg, dict(profile(), legacy=True))
        doc.pop('scope_sha256')
        save(self.pointer, dict(doc, generation=digest(doc)))
        with self.assertRaisesRegex(Invalid, 'SCOPE_BINDING'):
            self.copy()
        self.assertFalse(self.current.exists())

    def test_cache_symlink_or_busy(self):
        self.copy()
        lock = self.dest / '.receiving'
        lock.mkdir()
        with self.assertRaisesRegex(Invalid, 'CACHE_BUSY'):
            self.copy()
        lock.rmdir()
        name = self.late()
        try:
            (self.dest / name).symlink_to(self.src / name)
        except OSError:
            self.skipTest('symlink creation unavailable')
        with self.assertRaisesRegex(Invalid, 'CACHE_PATH'):
            self.copy()

    def test_cli_redacts_failing_path(self):
        result = subprocess.run([sys.executable, '-B', receive.__file__, '--config',
                                 str(self.root / 'internal-only'), '--snapshot', str(self.src),
                                 '--dest', str(self.dest)], capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(json.loads(result.stderr)['current_result'])
        self.assertNotIn(b'internal-only', result.stderr + result.stdout)


if __name__ == '__main__':
    unittest.main()
