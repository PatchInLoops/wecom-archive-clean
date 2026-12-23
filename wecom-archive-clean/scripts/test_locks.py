"""Offline process lifecycle tests for a private single-host workspace."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from archive import Invalid, parse, private_dir, save
from bridge import publish, pull_one
from clean import read_for_review, run
from demo import Fictional, event, profile
from locks import exclusive
from receive import receive
from start import workspace


HOLDER = """
from locks import exclusive
from start import workspace
import sys
with workspace(sys.argv[1]) as home:
    with exclusive(home/'inbox/.receiving', 'CACHE_BUSY'):
        with exclusive(home/'state/.writing', 'STATE_BUSY'):
            print('ready', flush=True)
            sys.stdin.read(1)
"""


class LockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.state = self.home/'state'
        self.inbox = self.home/'inbox'
        private_dir(self.state)
        private_dir(self.inbox)

    def test_process_death_releases_all_locks_without_queue_loss(self):
        config = self.home/'profile.json'
        save(config, profile())
        source = self.home/'source'
        provider = Fictional([event(1)])
        pull_one(source, provider)
        src = publish(source, provider)
        receive(config, src, self.inbox)
        report = run(config, self.inbox, self.state)
        q = self.state/'queue.json'
        before = q.read_bytes()
        key, row = next(iter(parse(before)['queue']['records'].items()))
        def review():
            return read_for_review(config, self.inbox, self.state, report['generation'],
                                   key, row['version'], lambda *_: True)
        with subprocess.Popen([sys.executable, '-B', '-c', HOLDER, str(self.home)],
                              cwd=Path(__file__).resolve().parent, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as holder:
            try:
                self.assertEqual(holder.stdout.readline().strip(), 'ready')
                with self.assertRaisesRegex(Invalid, 'JOB_BUSY'), workspace(self.home):
                    self.fail('second job accepted')
                with self.assertRaisesRegex(Invalid, 'CACHE_BUSY'):
                    receive(config, src, self.inbox)
                with self.assertRaisesRegex(Invalid, 'STATE_BUSY'):
                    run(config, self.inbox, self.state)
                with self.assertRaisesRegex(Invalid, 'STATE_BUSY'):
                    review()
            finally:
                holder.kill()
                holder.wait(timeout=10)
        self.assertNotEqual(holder.returncode, 0)
        self.assertEqual(q.read_bytes(), before)
        with workspace(self.home):
            self.assertEqual(receive(config, src, self.inbox)['copied'], 0)
            self.assertEqual(run(config, self.inbox, self.state)['changes'], {})
            self.assertEqual(review()['seq'], 1)
        with exclusive(self.state/'.writing', 'STATE_BUSY', reader=True):
            with self.assertRaisesRegex(Invalid, 'STATE_BUSY'):
                run(config, self.inbox, self.state)

    def test_refuse_legacy_markers_and_unknown_data(self):
        for name, code in (('.running', 'JOB_BUSY'), ('.receiving', 'CACHE_BUSY'),
                           ('.writing', 'STATE_BUSY')):
            old = self.home/name
            old.mkdir()
            with self.assertRaisesRegex(Invalid, code), exclusive(old, code):
                self.fail('legacy lock ignored')
            old.rmdir()
            guard = self.home/(name+'.lock')
            guard.write_bytes(b'foreign')
            with self.assertRaisesRegex(Invalid, code), exclusive(old, code):
                self.fail('unexpected lock contents')
            self.assertEqual(guard.read_bytes(), b'foreign')

    def test_refuse_symbolic_links_and_hard_links(self):
        target = self.home/'unrelated'
        target.touch(mode=0o600)
        old = self.home/'.running'
        guard = self.home/'.running.lock'
        for name, dest in ((old, target), (guard, target), (guard, self.home/'missing')):
            try:
                name.symlink_to(dest)
            except OSError:
                self.skipTest('symlink creation unavailable')
            with self.assertRaisesRegex(Invalid, 'JOB_BUSY'), workspace(self.home):
                self.fail('lock symlink accepted')
            self.assertTrue(name.is_symlink())
            name.unlink()
        self.assertFalse((self.home/'missing').exists())
        os.link(target, guard)
        with self.assertRaisesRegex(Invalid, 'JOB_BUSY'), workspace(self.home):
            self.fail('multi-link lock accepted')
        self.assertTrue(guard.samefile(target))

    def test_error_path_releases_and_preserves_original_error(self):
        with self.assertRaisesRegex(OSError, 'synthetic'), workspace(self.home):
            raise OSError('synthetic')
        with workspace(self.home):
            with self.assertRaisesRegex(Invalid, 'JOB_BUSY'), workspace(self.home):
                self.fail('same process reentered')
        self.assertEqual((self.home/'.running.lock').stat().st_size, 0)
