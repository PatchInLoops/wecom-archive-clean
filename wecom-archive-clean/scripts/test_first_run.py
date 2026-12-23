"""Offline first-use, replay and media completion checks with fictional inputs."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from archive import Invalid, read_snapshot
from bridge import collect_once, publish, pull_one
from demo import Fictional, event


def attachment(seq, fid):
    return event(seq, kind='file', value={'sdkfileid': fid})


class FirstUse(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.raw = Path(tmp.name)/'source'
        self.pointer = self.raw/'published'/'current.json'
        self.provider = Fictional([])

    def run_once(self, **kwargs):
        return collect_once(self.raw, self.provider, max_bytes=1024, first_match=True, **kwargs)

    def progress(self):
        with closing(sqlite3.connect(str(self.raw/'raw.sqlite'))) as db:
            return db.execute('SELECT seq,(SELECT COUNT(*) FROM messages),'
                              '(SELECT COUNT(*) FROM media) FROM progress').fetchone()

    def test_no_match_does_not_start_or_replace_publication(self):
        with self.assertRaisesRegex(Invalid, 'FIRST_MATCH_REQUIRED'):
            self.run_once()
        self.assertEqual(self.progress(), (0, 0, 0))
        self.assertFalse(self.pointer.exists())
        publish(self.raw, self.provider)
        before = self.pointer.read_bytes()
        self.provider.events = [event(1, room='elsewhere'), event(4, room='not-selected')]
        with self.assertRaisesRegex(Invalid, 'FIRST_MATCH_REQUIRED'):
            self.run_once(pages=3, limit=1)
        self.assertEqual(self.progress(), (0, 0, 0))
        self.assertEqual(self.pointer.read_bytes(), before)

    def test_budget_restart_then_match_then_normal_empty_and_skipped_pages(self):
        self.provider.events = [event(1, room='elsewhere'), event(3, room='other'),
                                attachment(5, 'item')]
        with self.assertRaisesRegex(Invalid, 'FIRST_MATCH_BUDGET'):
            self.run_once(pages=2, limit=1)
        self.assertEqual(self.progress(), (0, 0, 0))
        self.assertFalse(self.pointer.exists())
        result = self.run_once(pages=3, limit=1)
        self.assertEqual((result['received'], result['excluded'], result['included']), (3, 2, 1))
        self.assertEqual(self.progress(), (5, 1, 1))
        self.assertTrue(self.run_once()['empty_page'])
        self.provider.events.append(event(9, room='elsewhere'))
        self.assertEqual(self.run_once()['seq'], 9)
        self.assertEqual(self.progress(), (9, 1, 1))

    def test_after_first_match_restart_from_last_committed_page(self):
        self.provider.events = [event(1, room='elsewhere'), attachment(2,'a'), event(3)]
        self.provider.events[2]['decrypted']['msgid'] = 'wrong'
        with self.assertRaisesRegex(Invalid, 'IDENTITY'):
            self.run_once(pages=2, limit=2)
        # First matching page was complete. Its cursor and media are durable.
        self.assertEqual(self.progress(), (2, 1, 1))
        self.assertFalse(self.pointer.exists())
        self.provider.events[2] = event(3)
        self.assertEqual(self.run_once()['completed'], 1)
        self.assertEqual(self.progress(), (3, 2, 1))

    def test_first_match_in_bad_page_rolls_back_prefix_and_media(self):
        self.provider.events = [event(1, room='elsewhere'), event(3, room='elsewhere'),
                                attachment(5,'a'), event(4)]
        with self.assertRaisesRegex(Invalid, 'PAGE_ORDER'):
            self.run_once(pages=2, limit=2)
        self.assertEqual(self.progress(), (0, 0, 0))
        self.assertFalse(self.pointer.exists())
        self.provider.events.pop()
        with patch.object(self.provider, 'recheck', return_value=False, create=True):
            with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'):
                self.run_once(pages=2, limit=2)
        self.assertEqual(self.progress(), (0, 0, 0))
        self.assertFalse(self.pointer.exists())

    def test_idempotent_replay_preserves_original_sequence_and_download(self):
        original = attachment(1,'asset')
        replay = dict(original, seq=2, decrypted=dict(reversed(list(original['decrypted'].items()))))
        self.provider.events = [original, replay, event(4, room='elsewhere')]
        first = self.run_once()
        self.assertEqual((first['received'], first['included'], first['excluded'], first['replayed']),
                         (3, 1, 1, 1))
        self.assertEqual(first['completed'], 1)
        self.provider.events.extend([dict(original, seq=5), event(8)])
        second = self.run_once()
        self.assertEqual((second['included'], second['replayed'], second['attempted']), (1, 1, 0))
        self.assertEqual(self.progress(), (8, 2, 1))
        _, seq, messages, media = read_snapshot(self.pointer.parent,
                                               self.provider.corp, self.provider.scope)
        self.assertEqual((seq, messages['msg-1'][0], len(media['msg-1'])), (8, 1, 1))

    def test_original_id_cannot_change_body_metadata_or_visibility(self):
        original = event(1, flag=1)
        self.provider.events = [original]
        self.run_once()
        before = self.pointer.read_bytes()
        for change in [{'flag':True}, {'roomid':'elsewhere'}, {'text':{'content':'different'}}]:
            self.provider.events = [original, attachment(2,'item'),
                                    dict(original, seq=3,
                                         decrypted=dict(original['decrypted'], **change))]
            with self.assertRaisesRegex(Invalid, 'MESSAGE_CONFLICT'):
                self.run_once()
            self.assertEqual(self.progress(), (1, 1, 0))
            self.assertEqual(self.pointer.read_bytes(), before)
        self.provider.events = [original, dict(original, seq=3)]
        self.provider.permitted = lambda msg: False
        with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'):
            pull_one(self.raw, self.provider)
        self.assertEqual(self.progress(), (1, 1, 0))

    def test_end_of_message_pages_can_have_more_media(self):
        self.provider.events = [attachment(i, 'file-' + str(i)) for i in range(1, 52)]
        first = self.run_once(pages=2, media_limit=50)
        self.assertTrue(first['empty_page'])
        self.assertEqual((first['completed'], first['due'], first['pending'], first['deferred']),
                         (50, 1, 1, 0))
        self.assertIsNone(first['next_retry_seconds'])
        next_run = self.run_once()
        self.assertEqual((next_run['received'], next_run['completed'], next_run['pending']),
                         (0, 1, 0))

    def test_deferred_and_failed_are_separate_from_due(self):
        self.provider.events = [attachment(1, 'retry'), attachment(2,'expired'), attachment(3,'ready')]

        def chunks(fid):
            if fid == 'expired':
                raise Invalid('SDK_MEDIA_10010')
            raise RuntimeError('fictional transport failure')

        with patch.object(self.provider, 'chunks', chunks), patch('bridge.time.time', return_value=100):
            first = self.run_once(media_limit=2)
        self.assertEqual((first['due'], first['deferred'], first['failed'], first['pending']),
                         (1, 1, 1, 2))
        self.assertEqual(first['next_retry_seconds'], 30)
        with patch('bridge.time.time', return_value=120):
            second = self.run_once()
        self.assertEqual((second['completed'], second['due'], second['deferred'],
                          second['next_retry_seconds']), (1, 0, 1, 10))
        with patch('bridge.time.time', return_value=130):
            final = self.run_once()
        self.assertEqual((final['completed'], final['pending'], final['failed']), (1, 0, 1))
        self.assertIsNone(final['next_retry_seconds'])


if __name__ == '__main__':
    unittest.main()
