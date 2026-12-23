"""Offline fault injection for recall filtering, SQLite publication and intake."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from archive import Invalid, parts_for, read_snapshot, save
import bridge
import clean
from demo import Fictional, event, profile
import receive


class ExportRecall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.raw, self.source = root/'raw', root/'raw/published'
        self.dest, self.state, self.cfg = root/'inbox', root/'state', root/'cfg.json'
        self.p = Fictional([])
        save(self.cfg, dict(profile(), restrict=[]))

    def snapshot(self, root):
        return read_snapshot(root, self.p.corp, self.p.scope)

    def sync(self):
        receive.receive(self.cfg, self.source, self.dest)
        return clean.run(self.cfg, self.dest, self.state)

    def test_malformed_events_do_not_block_page_replay_or_later_messages(self):
        cases = [event(i, kind='revoke', value={'pre_msgid': value}) for i, value in
                 enumerate(('', '  \t', 'x\0y', None, 42, [], {}, 'msg-9'), 2)]
        missing = event(10, kind='revoke')
        del missing['decrypted']['revoke']
        cases += [missing, event(11, kind='revoke', value='bad'), event(12, kind='revoke', value={}),
                  event(13, kind='image', action='recall', value={'sdkfileid':'NO_DOWNLOAD'}),
                  event(14, text='已付款 HIDDEN', revoke=[]), event(15, kind='revoke', value=[])]
        self.p.events = [event(1), *cases, event(16)]
        report = bridge.collect_once(self.raw, self.p, max_bytes=512)
        self.assertEqual((report['seq'], report['included'], report['attempted']), (16, 16, 0))
        self.assertEqual(bridge.backfill(self.raw, self.p)['registered'], 0)
        initial = self.sync()
        self.assertEqual(initial['statuses'], dict(candidate=2, recall_conflict=len(cases)))
        self.assertIn('VERIFY_RECALL', initial['next_steps'])
        doc = clean.load_state(self.state/'queue.json')
        _, _, messages, media = self.snapshot(self.dest)
        for e in cases:
            mid = e['msgid']
            with self.subTest(seq=e['seq']):
                self.assertEqual(messages[mid], (e['seq'], e['decrypted']))
                self.assertEqual(media[mid], {})
                self.assertEqual(parts_for(messages[mid][1])['fragments'], [])
                key, row = next((k,r) for k,r in doc['records'].items() if r['seq'] == e['seq'])
                self.assertEqual(row['status'], 'recall_conflict')
                for keyname in ('thread','signals','target_key'):
                    self.assertNotIn(keyname, row)
                with self.assertRaisesRegex(Invalid, 'NOT_REVIEWABLE'):
                    clean.read_for_review(self.cfg, self.dest, self.state, doc['generation'],
                                          key, row['version'], lambda *_: True)
        self.assertNotIn('HIDDEN', str(doc))
        self.assertNotIn('NO_DOWNLOAD', str(doc))
        self.assertFalse(self.sync()['changes'])
        self.p.events += [dict(cases[-1], seq=17), event(18)]
        self.assertEqual(bridge.collect_once(self.raw, self.p, max_bytes=512)['replayed'], 1)
        later = self.sync()
        self.assertEqual(later['source_seq'], 18)
        self.assertEqual(later['statuses'], dict(candidate=3, recall_conflict=len(cases)))

    def test_ambiguous_type_cannot_authorize_content_or_withdraw_a_known_target(self):
        self.p.events = [event(1), event(2, kind='image', value={'sdkfileid':'unused'},
                                      action='recall', revoke={'pre_msgid':'msg-1'})]
        self.assertEqual(bridge.collect_once(self.raw, self.p, max_bytes=512)['attempted'], 0)
        self.assertEqual(self.sync()['statuses'], dict(recall_pending=1, recall_conflict=1))

    def test_group_boundary_and_known_target_exception(self):
        self.p.events = [event(1), event(2, room='outside', kind='revoke', value=[]),
                         event(3, room='', kind='revoke', value={'pre_msgid':'msg-3'}),
                         event(4, room='outside', action='recall', revoke={'pre_msgid':'msg-1'}),
                         event(5, room='', kind='revoke', value={'pre_msgid':'msg-1'})]
        report = bridge.collect_once(self.raw, self.p, max_bytes=512)
        self.assertEqual((report['included'], report['excluded']), (2, 3))
        self.assertEqual(self.sync()['statuses'], dict(withdrawn=1, recall=1))
        self.assertEqual(set(self.snapshot(self.dest)[2]), {'msg-1','msg-5'})

    def test_no_target_must_use_normal_scope_not_a_recall_exception(self):
        self.p.events = [event(1, kind='revoke', value={'pre_msgid':'\ud800'}),
                         event(2, kind='revoke', value={}, room='outside'), event(3)]
        with patch.object(self.p, 'permitted_recall', return_value=True) as callback:
            report = bridge.collect_once(self.raw, self.p, max_bytes=512)
            callback.assert_not_called()
        self.assertEqual((report['seq'], report['included'], report['excluded']), (3, 2, 1))
        self.assertEqual(self.sync()['statuses'], dict(candidate=1, recall_conflict=1))
        self.assertEqual(set(self.snapshot(self.dest)[2]), {'msg-1','msg-3'})

    def test_external_source_cannot_smuggle_malformed_events_into_selected_group(self):
        self.p.permitted = lambda _: True
        self.p.events = [event(1), event(2, room='outside', action='recall', revoke={'pre_msgid':'msg-1'})]
        bridge.collect_once(self.raw, self.p, max_bytes=512)
        with self.assertRaisesRegex(Invalid, 'OUTSIDE_PARTITION'):
            self.sync()
        self.assertFalse((self.dest/'current.json').exists())

    def test_untrusted_identity_still_rolls_back_page(self):
        self.p.events = [event(1), event(2, kind='revoke', value={}, corp='outside'), event(3)]
        with self.assertRaisesRegex(Invalid, 'IDENTITY'):
            bridge.collect_once(self.raw, self.p, max_bytes=512)
        with closing(bridge.connect(self.raw, self.p)) as db:
            self.assertEqual(db.execute('SELECT seq FROM progress').fetchall(), [(0,)])
            self.assertEqual(db.execute('SELECT count(*) FROM messages').fetchone(), (0,))
        self.assertFalse((self.source/'current.json').exists())

    def stage(self):
        self.p.events = [event(1)]
        bridge.collect_once(self.raw, self.p, max_bytes=512)
        self.assertEqual(self.sync()['source_seq'], 1)
        self.p.events.append(event(2))
        bridge.pull_one(self.raw, self.p)

    def test_corrupt_stale_temporary_files_are_never_reopened(self):
        self.stage()
        stale = [self.raw/'snapshot.tmp', self.source/'snapshot.tmp', self.source/'db/snapshot.tmp']
        old = self.raw/'.snapshot-aborted'
        old.mkdir()
        stale.extend((old/'snapshot.db', old/'snapshot.db-wal'))
        for path in stale:
            path.write_bytes(b'not a database')
        bridge.publish(self.raw, self.p)
        self.assertEqual(self.sync()['source_seq'], 2)
        self.assertTrue(all(path.read_bytes() == b'not a database' for path in stale))

    def test_backup_check_fails_before_installing_database_or_pointer(self):
        self.stage()
        connect = sqlite3.connect

        class Damaged(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql.lower() == 'pragma quick_check':
                    return super().execute("SELECT 'corrupt'")
                return super().execute(sql, *args)

        def open_db(path, **kwargs):
            if Path(path) != self.raw/'raw.sqlite':
                kwargs['factory'] = Damaged
            return connect(path, **kwargs)

        objects = set((self.source/'db').iterdir())
        old = (self.source/'current.json').read_bytes()
        with patch.object(bridge.sqlite3, 'connect', side_effect=open_db):
            with self.assertRaisesRegex(Invalid, 'BACKUP'):
                bridge.publish(self.raw, self.p)
        self.assertEqual(set((self.source/'db').iterdir()), objects)
        self.assertEqual((self.source/'current.json').read_bytes(), old)
        self.assertEqual(self.snapshot(self.source)[1], 1)
        bridge.publish(self.raw, self.p)
        self.assertEqual(self.sync()['source_seq'], 2)

    def test_incomplete_sidecar_is_not_published(self):
        self.stage()
        connect = sqlite3.connect

        class Unfinished(sqlite3.Connection):
            def close(self):
                path = self.execute('PRAGMA database_list').fetchone()[2]
                super().close()
                Path(path + '-wal').write_bytes(b'incomplete')

        def open_db(path, **kwargs):
            if Path(path) != self.raw/'raw.sqlite':
                kwargs['factory'] = Unfinished
            return connect(path, **kwargs)

        with patch.object(bridge.sqlite3, 'connect', side_effect=open_db):
            with self.assertRaisesRegex(Invalid, 'BACKUP'):
                bridge.publish(self.raw, self.p)
        self.assertFalse(list(self.raw.glob('.snapshot-*')))
        self.assertEqual(self.snapshot(self.source)[1], 1)
        bridge.publish(self.raw, self.p)
        self.assertEqual(self.sync()['source_seq'], 2)

    def test_flush_failure_keeps_last_committed_pointers_and_can_retry(self):
        self.stage()
        old = (self.source/'current.json').read_bytes()
        objects = set((self.source/'db').iterdir())
        with patch.object(bridge.os, 'fsync', side_effect=OSError('flush')):
            with self.assertRaisesRegex(OSError, 'flush'):
                bridge.publish(self.raw, self.p)
        self.assertEqual(set((self.source/'db').iterdir()), objects)
        with patch.object(bridge, 'sync_directory', side_effect=OSError('folder')):
            with self.assertRaisesRegex(OSError, 'folder'):
                bridge.publish(self.raw, self.p)
        self.assertEqual((self.source/'current.json').read_bytes(), old)
        self.assertEqual(self.snapshot(self.source)[1], 1)
        bridge.publish(self.raw, self.p)
        with patch.object(receive, 'sync_directory', side_effect=OSError('folder')):
            with self.assertRaisesRegex(OSError, 'folder'):
                self.sync()
        self.assertEqual((self.dest/'current.json').read_bytes(), old)
        self.assertEqual(self.snapshot(self.dest)[1], 1)
        self.assertEqual(self.sync()['source_seq'], 2)


if __name__ == '__main__':
    unittest.main()
