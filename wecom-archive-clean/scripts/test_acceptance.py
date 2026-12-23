"""End-to-end beta release checks using disposable synthetic sources."""
import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from archive import Invalid, parse, save
from demo import Fictional, event, profile
from start import cycle, trial, workspace


class Acceptance(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.home = stack.enter_context(workspace(root/'trial'))
        self.cfg = dict(profile(), restrict=[])
        save(self.home/'profile.json', self.cfg)

    def check(self):
        self.assertEqual(parse((self.home/'profile.json').read_bytes()), self.cfg)

    def run_batch(self, feed, **options):
        return cycle(self.home, feed, self.check, first_match=True, **options)

    def test_public_demo_second_workspace(self):
        result = trial()
        self.assertEqual(result['mode'], 'synthetic')
        self.assertFalse(result['connected'])
        self.assertEqual(result['independent_receiver'],
                         dict(new=3, replay_copied=0, replay_changes={}))
        self.assertEqual(result['late_at_same_seq']['distinct_sha256'], 1)
        self.assertEqual(result['after_recall']['withdrawn'], 1)

    def test_nonmatching_scope_does_not_consume_the_cursor(self):
        feed = Fictional([event(1, room='elsewhere'), event(2, room='elsewhere')])
        with self.assertRaisesRegex(Invalid, 'FIRST_MATCH_REQUIRED'):
            self.run_batch(feed)
        with contextlib.closing(sqlite3.connect(self.home/'raw'/'raw.sqlite')) as db:
            self.assertEqual(db.execute('SELECT seq FROM progress').fetchone(), (0,))
        for path in ['inbox/current.json', 'state/queue.json', 'raw/published/current.json']:
            self.assertFalse((self.home/path).exists())
        feed.events.append(event(3))
        result = self.run_batch(feed)
        self.assertEqual(result['collection']['excluded'], 2)
        self.assertEqual(result['cleaning']['changes'], {'new':1})

    def test_empty_page_does_not_hide_fifty_first_file(self):
        feed = Fictional([event(n, kind='file', value={'sdkfileid':str(n)})
                          for n in range(1,52)])
        first = self.run_batch(feed)
        self.assertFalse(first['more_pages'])
        self.assertTrue(first['media_pending'])
        self.assertFalse(first['received_all_registered'])
        self.assertEqual(first['collection']['completed'],50)
        self.assertEqual(first['next_steps'],['FETCH_MORE_MEDIA'])
        self.assertEqual(first['cleaning']['attachments']['actionable'],1)
        second = self.run_batch(feed)
        self.assertEqual(second['collection']['received'],0)
        self.assertEqual(second['collection']['completed'],1)
        self.assertEqual(second['cleaning']['attachments']['received'],51)
        self.assertTrue(second['received_all_registered'])
        self.assertEqual(second['next_steps'], [])
        again = self.run_batch(feed)
        self.assertEqual(again['intake']['copied'],0)
        self.assertEqual(again['cleaning']['changes'],{})

    def test_deferred_and_failed_media_have_distinct_actions(self):
        feed = Fictional([event(1,kind='image',value={'sdkfileid':'retry'}),
                          event(2,kind='file',value={'sdkfileid':'expired'})])
        def unavailable(fid):
            raise Invalid('SDK_MEDIA_10010' if fid=='expired' else 'MEDIA_IO_FAILED')
        with patch.object(feed,'chunks',unavailable):
            result=self.run_batch(feed)
        self.assertEqual(result['collection']['deferred'],1)
        self.assertEqual(result['collection']['failed'],1)
        self.assertGreater(result['collection']['next_retry_seconds'],0)
        self.assertEqual(result['next_steps'], ['WAIT_FOR_RETRY','INSPECT_FAILED_MEDIA'])
        self.assertFalse(result['received_all_registered'])
