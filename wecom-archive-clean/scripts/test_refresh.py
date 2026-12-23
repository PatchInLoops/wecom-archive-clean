"""Cross-generation tests using the normal local workflow and synthetic inputs."""
import shutil
import unittest
from unittest.mock import patch

from archive import Invalid, digest, parse, save
import bridge
import clean
from demo import event
from locks import exclusive
import start
import test_revisions


class Refresh(unittest.TestCase):
    def setUp(self):
        self.trial = t = test_revisions.Revisions()
        self.addCleanup(t.doCleanups)
        t.setUp()
        self.home = t.home
        self.cfg = t.home/'profile.json'
        self.state = t.home/'state'
        self.inbox = t.home/'inbox'

    def row(self, seq):
        doc = self.trial.doc()
        return next((k,r) for k,r in doc['records'].items() if r['seq'] == seq)

    def view(self, seq, snapshot=None):
        key, row = self.row(seq)
        return clean.read_for_review(self.cfg, snapshot or self.inbox, self.state,
                                     self.trial.doc()['generation'], key,
                                     row['version'], lambda *_: True)

    def test_advanced_inbox_failed_review_and_retained_input(self):
        t = self.trial
        t.export(event(1, 'original'), event(2, kind='image', value={'sdkfileid':'example'}))
        bridge.collect_once(t.root/'raw',t.provider,max_bytes=512)
        t.sync()
        t.review(1,2)
        self.assertTrue(self.view(1)['fragments'])
        self.assertTrue(self.view(2)['media_sha256'])
        previous = t.queue.read_bytes()
        old = t.decisions(1,2)
        retained = shutil.copytree(t.source, t.root/'retained')
        t.export(event(3, kind='revoke', value={'pre_msgid':'msg-1'}),
                 event(5, kind='revoke', value={'pre_msgid':'msg-2'}))
        with self.assertRaisesRegex(Invalid, 'STALE_REVIEW'):
            t.sync(decisions=old)
        self.assertEqual(t.queue.read_bytes(), previous)
        self.assertNotEqual(t.doc()['generation'],parse((self.inbox/'current.json').read_bytes())['generation'])
        for snapshot in (self.inbox, retained):
            for seq in (1,2):
                with self.assertRaisesRegex(Invalid, 'STALE_REVIEW'):
                    self.view(seq, snapshot)
            with self.assertRaisesRegex(Invalid, 'STALE_REVIEW'):
                clean.run(self.cfg,snapshot,self.state,old)
        result = t.sync()
        self.assertEqual(result['statuses'],dict(withdrawn=2,recall=2))
        self.assertEqual(result['reviewed'],{})
        self.assertEqual(result['attachments']['occurrences'],0)
        for seq in (1,2):
            t.assert_hidden(seq)
            with self.assertRaisesRegex(Invalid, 'STALE_REVIEW'):
                self.view(seq,retained)
        self.assertFalse(t.sync()['changes'])

    def test_live_commit_then_export_interruption(self):
        t = self.trial
        t.provider.events = [event(1, 'first')]
        def cycle():
            with start.workspace(self.home):
                start.bind(self.home,t.cfg,'live')
                return start.cycle(self.home,t.provider,lambda: True)
        cycle()
        self.assertEqual(self.view(1)['seq'],1)
        t.provider.events.append(event(2,kind='revoke',value={'pre_msgid':'msg-1'}))
        with patch.object(bridge,'publish',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                cycle()
        self.assertTrue((self.home/'.refresh').is_file())
        with self.assertRaisesRegex(Invalid,'STALE_REVIEW'):
            self.view(1)
        self.assertEqual(cycle()['collection']['received'],0)
        t.assert_hidden(1)
        self.assertFalse((self.home/'.refresh').exists())

    def test_read_waits_for_writer_and_inbox_switch(self):
        t = self.trial
        t.export(event(1))
        t.sync()
        with start.workspace(self.home), self.assertRaisesRegex(Invalid,'JOB_BUSY'):
            self.view(1)
        with exclusive(self.inbox/'.receiving','CACHE_BUSY'), self.assertRaisesRegex(Invalid,'CACHE_BUSY'):
            self.view(1)
        with patch.object(start,'receive',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                t.sync()
        with self.assertRaisesRegex(Invalid,'STALE_REVIEW'):
            self.view(1)
        t.sync()
        self.assertEqual(self.view(1)['seq'],1)

    def test_cross_batch_and_same_cursor_late_image(self):
        t = self.trial
        t.export(event(1, '已付款，样例'))
        t.sync()
        source = self.row(1)[0]
        t.export(event(2,kind='image',value={'sdkfileid':'example'}))
        waiting = t.sync()
        hints = [dict(key=source,signals=['payment_claim'])]
        self.assertEqual(self.row(2)[1]['context_signals'],hints)
        self.assertEqual(waiting['attachments']['missing'],1)
        bridge.collect_once(t.root/'raw',t.provider,max_bytes=512)
        arrived = t.sync()
        self.assertEqual(waiting['source_seq'],arrived['source_seq'])
        self.assertNotEqual(waiting['generation'],arrived['generation'])
        self.assertEqual(arrived['attachments']['received'],1)
        self.assertEqual(self.row(2)[1]['context_signals'],hints)
        self.assertTrue(self.view(2)['media_sha256'])
        self.assertEqual(t.sync()['changes'],{})
        self.assertNotIn('已付款',t.queue.read_text())
        t.review(1,2)
        t.export(event(3,kind='revoke',value={'pre_msgid':'msg-1'}))
        result = t.sync()
        self.assertEqual(result['reviewed'],{})
        self.assertEqual(result['held_reviews'],{'follow_up':1})
        self.assertNotIn('context_signals',self.row(2)[1])
        self.assertEqual(self.row(2)[1]['status'],'read_media')
        t.assert_hidden(1)

    def test_same_label_different_hits_require_review_including_neighbours(self):
        t = self.trial
        t.cfg['signals']={'pay':['已付款']}
        t.approve()
        t.export(event(1,'已付款，已转账'),event(2,'收到'),
                 event(3,kind='image',value={'sdkfileid':'example'}),event(5,'unrelated'))
        bridge.collect_once(t.root/'raw',t.provider,max_bytes=512)
        t.sync()
        t.review(1,2,3,5)
        # Reordering terms, duplicates and adding an unobserved term are harmless.
        t.cfg['signals']={'pay':['未出现','已付款','已付款']}
        t.approve()
        self.assertEqual(t.sync()['reviewed'],{'follow_up':4})
        t.cfg['signals']={'pay':['转账']}
        t.approve()
        result = t.sync()
        self.assertEqual(result['held_reviews'],{'follow_up':3})
        self.assertEqual(result['reviewed'],{'follow_up':1})
        self.assertEqual(self.row(1)[1]['signals'],['pay'])
        for seq in (1,2,3):
            self.assertIn('held_review',self.row(seq)[1])
            self.assertEqual(self.view(seq)['seq'],seq)
        self.assertNotIn('转账',t.queue.read_text())
        self.assertEqual(t.sync()['changes'],{})
        t.review(1,2,3)
        t.export(event(6,kind='revoke',value={'pre_msgid':'msg-1'}))
        t.sync()
        self.assertNotIn(self.row(1)[0],t.doc()['hit_digests'])

    def test_legacy_missing_hit_info_uses_only_verified_old_rules(self):
        t = self.trial
        t.export(event(1,'已付款'),event(2,'another'))
        t.sync()
        t.review(1,2)
        old = parse(t.queue.read_bytes())
        old.pop('checksum')
        old['queue'].pop('hit_digests',None)
        old['checksum']=digest(old)
        save(t.queue,old)
        prior = dict(t.cfg)
        t.cfg['signals']={'payment_claim':['已付款','not-present']}
        t.approve()
        with self.assertRaisesRegex(Invalid,'PROFILE_CHANGED'):
            t.sync(previous_cfg=t.cfg)
        self.assertEqual(t.sync(previous_cfg=prior)['reviewed'],{'follow_up':2})
        save(t.queue,old)
        # No prior profile and no old hit digest. Do not guess from the label.
        result = t.sync()
        self.assertEqual(result['held_reviews'],{'follow_up':1})
        self.assertEqual(result['reviewed'],{'follow_up':1})

    def test_rename_remove_restore_and_recheck_neighbours(self):
        t = self.trial
        t.export(event(1,'临时标记'),event(2,'收到'),event(3,kind='image',value={'sdkfileid':'example'}),
                 event(5,'unrelated'))
        bridge.collect_once(t.root/'raw',t.provider,max_bytes=512)
        t.sync()
        t.review(1,2,3,5)
        old = t.decisions(1,2,3)
        prior = dict(t.cfg['signals'])
        t.cfg['signals'] = {'hint':['临时标记']}
        t.approve()
        result = t.sync()
        self.assertEqual(result['changes']['review_held'],3)
        self.assertEqual(result['changes']['review_retained'],1)
        for seq in (2,3):
            self.assertEqual(self.row(seq)[1]['context_signals'],
                             [dict(key=self.row(1)[0],signals=['hint'])])
            self.assertNotIn('review', self.row(seq)[1])
            self.assertEqual(self.view(seq)['seq'],seq)
        self.assertEqual(t.sync()['changes'],{})
        t.cfg['signals'] = prior
        t.approve()
        result = t.sync()
        self.assertEqual(result['held_reviews'],{'follow_up':3})
        self.assertEqual(result['reviewed'],{'follow_up':1})
        for seq in (2,3):
            self.assertNotIn('context_signals',self.row(seq)[1])
        with self.assertRaisesRegex(Invalid, 'NOT_REVIEWABLE'):
            t.sync(decisions=old)
        self.assertEqual(t.sync()['held_reviews'],{'follow_up':3})
        t.review(1,2,3)
        self.assertEqual(t.sync()['reviewed'],{'follow_up':4})


if __name__ == '__main__':
    unittest.main()
