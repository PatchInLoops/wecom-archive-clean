"""Offline tests of collection, bounded retries and historical registration."""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from archive import Invalid, read_snapshot
from bridge import backfill, collect_once, pull_one
from demo import Fictional, event


def attachment(seq, fid, **fields):
    return event(seq, kind='file', value=dict(sdkfileid=fid, **fields))


class Collector(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.raw = Path(tmp.name) / 'raw'
        self.src = self.raw / 'published'
        self.p = Fictional([])

    def cycle(self, **opts):
        return collect_once(self.raw, self.p, max_bytes=128, **opts)

    def query(self, sql):
        with closing(sqlite3.connect(str(self.raw/'raw.sqlite'))) as conn:
            result = conn.execute(sql).fetchall()
            conn.commit()
            return result

    def test_room_scope_filters_after_decryption_and_before_storage(self):
        denied = event(1, room='different-room', kind='image', value={'sdkfileid': 'outside'})
        self.p.events = [denied, event(2)]
        with patch.object(self.p, 'decrypt', wraps=self.p.decrypt) as decrypt:
            report = self.cycle()
        self.assertEqual([call.args[0]['seq'] for call in decrypt.call_args_list], [1, 2])
        self.assertEqual((report['included'], report['excluded']), (1, 1))
        self.assertEqual(self.query('SELECT seq FROM messages'), [(2,)])
        self.assertEqual(self.query('SELECT COUNT(*) FROM media'), [(0,)])

    def test_budget_and_empty_page(self):
        self.p.events = [attachment(1, 'a'), attachment(3, 'b'), event(4, room='elsewhere')]
        first = self.cycle(limit=1, pages=2, media_limit=0)
        self.assertEqual((first['seq'], first['included'], first['pending']), (3, 2, 2))
        self.assertFalse(first['empty_page'])
        second = self.cycle(limit=1, pages=5, media_limit=1)
        self.assertEqual((second['pages'], second['excluded'], second['pending']), (2, 1, 1))
        self.assertTrue(second['empty_page'])
        third = self.cycle()
        self.assertEqual((third['received'], third['completed'], third['seq']), (0, 1, 4))
        self.assertEqual(self.cycle()['attempted'], 0)
        read_snapshot(self.src, self.p.corp, self.p.scope)

    def test_failures_are_isolated_and_sanitized(self):
        self.p.events = [attachment(1, 'expired'), attachment(2, 'transient'),
                         attachment(3, 'large'), attachment(4, 'precheck', filesize=129),
                         attachment(5, 'good', filesize=len(self.p.content),
                                    md5sum=hashlib.md5(self.p.content, usedforsecurity=False).hexdigest().upper())]
        calls = []

        def chunks(fid):
            calls.append(fid)
            if fid == 'expired':
                raise Invalid('SDK_MEDIA_10010')
            if fid == 'transient':
                raise RuntimeError('do-not-log-this')
            return [b'x' * 129 if fid == 'large' else self.p.content]

        with patch.object(self.p, 'chunks', chunks), patch('bridge.time.time', return_value=100):
            report = self.cycle()
            self.assertEqual(self.cycle()['attempted'], 0)
        self.assertNotIn('precheck', calls)
        self.assertEqual(report['errors'], dict(SDK_MEDIA_10010=1, MEDIA_IO_FAILED=1,
                                                MEDIA_LOCAL_SIZE_LIMIT=2))
        self.assertEqual((report['completed'], report['failed'], report['pending']), (1, 3, 1))
        self.assertNotIn('do-not-log-this', str(self.query('SELECT * FROM media_attempts')))
        with patch('bridge.time.time', return_value=130):
            recovered = self.cycle()
        self.assertEqual((recovered['completed'], recovered['pending'], recovered['failed']), (1, 0, 3))
        self.assertEqual(backfill(self.raw, self.p)['registered'], 0)
        self.assertEqual(self.cycle()['attempted'], 0)
        read_snapshot(self.src, self.p.corp, self.p.scope)

    def test_validation_stops_after_repeated_failures(self):
        self.p.events = [event(1, kind='voice', value=dict(sdkfileid='a', voice_size=3)),
                         event(2, kind='image', value=dict(sdkfileid='b', imagesize=10)),
                         attachment(3, 'c', md5sum='0'*32), attachment(4, 'stalled')]
        self.p.chunks = lambda fid: [b''] if fid == 'stalled' else [self.p.content]
        for now in (100, 130, 190):
            with patch('bridge.time.time', return_value=now):
                report = self.cycle()
                self.assertEqual(report['errors'], dict(MEDIA_SIZE_MISMATCH=2,
                                                        MEDIA_MD5_MISMATCH=1, MEDIA_NO_PROGRESS=1))
        self.assertEqual(report['failed'], 4)
        self.assertEqual(self.cycle()['attempted'], 0)
        self.assertFalse(list((self.src/'media').iterdir()))

    def test_conflicting_duplicate_metadata(self):
        self.p.events = [event(1, kind='mixed', value=dict(item=[
            dict(type='file', content=dict(sdkfileid='duplicate', filesize=n)) for n in (1, 2)]))]
        self.assertEqual(self.cycle()['errors'], {'MEDIA_METADATA_CONFLICT': 1})
        self.assertEqual(self.cycle()['failed'], 1)

    def test_history_repair_is_bounded_and_idempotent(self):
        nested = dict(type='chatrecordimage', content=json.dumps({'sdkfileid':'image'}))
        self.p.events = [event(1), event(7, kind='chatrecord', value=dict(item=[
            nested, dict(type='file', content='{'), nested])), event(8, room='elsewhere')]
        pull_one(self.raw, self.p)
        self.query('DELETE FROM media')
        first = backfill(self.raw, self.p, limit=1)
        self.assertEqual(first, dict(scanned=1, after=1, issues=0, registered=0))
        second = backfill(self.raw, self.p, after=first['after'])
        self.assertEqual(second, dict(scanned=1, after=7, issues=1, registered=1))
        self.assertEqual(backfill(self.raw, self.p, after=7)['scanned'], 0)
        self.assertEqual(backfill(self.raw, self.p)['registered'], 0)
        report = self.cycle()
        self.assertEqual((report['received'], report['seq'], report['completed']), (0, 8, 1))

    def test_recheck_before_pointer_swap(self):
        self.p.events = [event(1)]
        self.cycle()
        before = (self.src/'current.json').read_bytes()
        self.p.events.append(event(2))
        with patch.object(self.p, 'recheck', side_effect=[True, False], create=True):
            with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'):
                self.cycle()
        self.assertEqual((self.src/'current.json').read_bytes(), before)

    def test_lost_scope_during_media_blocks_publication(self):
        self.p.events = [attachment(1, 'denied')]
        with patch.object(self.p, 'chunks', side_effect=Invalid('SCOPE_UNCERTAIN')):
            with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'):
                self.cycle()
        self.assertFalse((self.src/'current.json').exists())
        self.assertEqual(self.query('SELECT * FROM media_attempts'), [])

    def test_recall_callback_sees_same_transaction(self):
        observed = []
        self.p.permitted_recall = lambda message, known: observed.append(known) or known
        self.p.events = [event(1), event(2, kind='revoke', room='', value=dict(pre_msgid='msg-1')),
                         event(3, kind='revoke', room='', value=dict(pre_msgid='unknown'))]
        self.assertEqual(self.cycle()['included'], 2)
        self.assertEqual(observed, [True, False])


if __name__ == '__main__':
    unittest.main()
