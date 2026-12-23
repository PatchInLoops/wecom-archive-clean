"""Synthetic regression checks for scope, ambiguous recalls and rule-only upgrades."""
from pathlib import Path
import tempfile
import unittest

from archive import Invalid, digest, parse, save
from bridge import collect_once
import clean
from demo import event, Fictional, profile as example
import setup_host
import start


class Revisions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root/'home'
        self.queue = self.home/'state/queue.json'
        self.provider = Fictional([])
        self.cfg = example()
        setup_host.initialize(self.home)
        self.approve()

    def approve(self):
        save(self.home/'profile.json', self.cfg)
        save(self.home/'approval.json', dict(approved_profile=clean.profile(self.cfg),
                                            archive_userid='', all_api_authorized=False))

    def export(self, *events):
        self.provider.events.extend(events)
        collect_once(self.root/'raw', self.provider, max_bytes=512, media_limit=0, pages=3)
        self.source = self.root/'raw/published'

    def sync(self, **kwargs):
        with start.workspace(self.home):
            return start.local(self.home, self.source, **kwargs)['cleaning']

    def doc(self):
        return parse(self.queue.read_bytes())['queue']

    def decisions(self, *seqs):
        doc = self.doc()
        items = [dict(key=k, version=r['version'], decision='follow_up')
                 for k,r in doc['records'].items() if r['seq'] in seqs]
        self.assertEqual(len(items), len(seqs))
        path = self.root/'decisions.json'
        save(path, dict(generation=doc['generation'], items=items))
        return path

    def review(self, *seqs):
        self.sync(decisions=self.decisions(*seqs))

    def assert_hidden(self, seq):
        doc = self.doc()
        key, row = next((k,r) for k,r in doc['records'].items() if r['seq']==seq)
        with self.assertRaisesRegex(Invalid, 'NOT_REVIEWABLE'):
            clean.read_for_review(self.home/'profile.json', self.home/'inbox', self.home/'state',
                                  doc['generation'], key, row['version'], lambda *_: True)
        self.assertNotIn('signals', row)
        self.assertNotIn('thread', row)

    def test_wrong_room_does_not_publish_even_for_standalone(self):
        self.export(event(1),event(2))
        save(self.home/'profile.json',dict(self.cfg, rooms=['wrong']))
        with self.assertRaisesRegex(Invalid,'OUTSIDE_PARTITION'):
            clean.run(self.home/'profile.json', self.source, self.home/'state')
        self.assertFalse(self.queue.exists())

    def test_wrong_room_in_true_legacy_snapshot(self):
        self.export(event(1))
        self.cfg.update(legacy=True, rooms=['wrong'])
        save(self.home/'profile.json', self.cfg)
        pointer = self.source/'current.json'
        manifest = parse(pointer.read_bytes())
        for key in ('corp','scope_sha256','generation'):
            manifest.pop(key)
        manifest['generation'] = digest(manifest)
        save(pointer, manifest)
        with self.assertRaisesRegex(Invalid,'OUTSIDE_PARTITION'):
            clean.run(self.home/'profile.json', self.source, self.home/'state')
        self.assertFalse(self.queue.exists())

    def test_empty_is_not_verification(self):
        self.export()
        report = self.sync()
        self.assertEqual((report['scope_status'], report['scope_matches']), ('empty',0))
        self.assertIn('VERIFY_SCOPE',report['next_steps'])
        self.export(event(1,restricted=True))
        result = self.sync()
        self.assertEqual(result['scope_matches'],1)
        self.assertEqual(result['statuses'],{'restricted':1})
        self.assertFalse(self.sync()['changes'])

    def test_orphan_recall_before_conflicting_original(self):
        self.export(event(1,kind='revoke',value={'pre_msgid':'msg-2'}))
        self.assertEqual(self.sync()['scope_status'],'recalls_only')
        self.export(event(2,**{'from':'another'}))
        result = self.sync()
        self.assertEqual(result['statuses'],dict(recall_conflict=1,recall_pending=1))
        self.assertEqual(result['orphan_recalls'],0)
        self.assert_hidden(2)

    def test_conflicting_recall_holds_reviews_and_keeps_missing_count(self):
        self.export(event(1,'hidden sample'),event(2,kind='file',value={'sdkfileid':'test'}))
        self.sync()
        self.review(1)
        self.export(event(3,kind='revoke',room='other',value={'pre_msgid':'msg-1'}),
                    event(4,kind='revoke',value={'pre_msgid':'msg-2'},**{'from':'other'}))
        report = self.sync()
        self.assertEqual(report['statuses'],dict(recall_conflict=2,recall_pending=2))
        self.assertEqual(report['held_reviews'],{'follow_up':1})
        self.assertEqual(report['attachments']['actionable'],1)
        self.assertIsNone(report['reviewed_or_excluded_through'])
        self.assertNotIn('hidden sample',self.queue.read_text())
        self.assertIn('VERIFY_RECALL',report['next_steps'])
        self.assertEqual(self.sync()['changes'],{})
        self.assertEqual(self.sync()['held_reviews'],{'follow_up':1})
        self.assert_hidden(1)
        self.assert_hidden(2)
        old=self.queue.read_bytes()
        with self.assertRaisesRegex(Invalid,'NOT_REVIEWABLE'):
            self.review(1)
        self.assertEqual(self.queue.read_bytes(),old)
        self.export(event(5,kind='revoke',value={'pre_msgid':'msg-1'}))
        valid = self.sync()
        self.assertEqual(valid['statuses']['withdrawn'],1)
        self.assertFalse(valid['held_reviews'])
        self.assert_hidden(1)

    def test_valid_recall_wins_even_if_conflict_arrives_later(self):
        self.export(event(1),event(2,room='',kind='revoke',value={'pre_msgid':'msg-1'}))
        self.assertEqual(self.sync()['statuses']['withdrawn'],1)
        self.export(event(3,kind='revoke',room='other',value={'pre_msgid':'msg-1'}))
        self.assertEqual(self.sync()['statuses'],{'recall':1,'recall_conflict':1,'withdrawn':1})
        self.assert_hidden(1)

    def test_direct_recipient_conflict(self):
        self.cfg.update(rooms=[],direct_pairs=[['actor-b','actor-a']])
        self.approve()
        self.provider.permitted=lambda _: True
        self.export(event(1,room=''),event(2,room='',tolist=['elsewhere'],kind='revoke',
                                           value={'pre_msgid':'msg-1'}))
        self.assertEqual(self.sync()['statuses'],{'recall_pending':1,'recall_conflict':1})
        self.assert_hidden(1)

    def test_signal_change_reapproval_and_stale_decisions(self):
        self.export(event(1,'check'),event(2,'same'))
        self.sync()
        self.review(1,2)
        old = self.queue.read_bytes()
        before = self.decisions(2)
        self.cfg['signals']['extra']=['check']
        save(self.home/'profile.json',self.cfg)
        with self.assertRaisesRegex(Invalid,'PROFILE_APPROVAL_REQUIRED'):
            self.sync()
        self.assertEqual(old,self.queue.read_bytes())
        self.approve()
        with self.assertRaisesRegex(Invalid,'NOT_REVIEWABLE|STALE_REVIEW'):
            self.sync(decisions=before)
        self.assertEqual(old,self.queue.read_bytes())
        result=self.sync()
        self.assertEqual(result['reviewed'], {'follow_up':1})
        self.assertEqual(result['held_reviews'], {'follow_up':1})
        self.assertEqual(result['changes']['review_retained'],1)
        self.assertEqual(result['changes']['review_held'],1)
        self.assertEqual(self.sync()['changes'],{})
        self.assertIn('RECHECK_HELD_REVIEWS',self.sync()['next_steps'])
        self.review(1)
        self.assertEqual(self.sync()['held_reviews'],{})
        self.assertEqual(self.sync()['reviewed'],{'follow_up':2})

    def test_reapproval_cannot_expand_scope_or_change_mode(self):
        self.export(event(1))
        self.sync()
        before = self.queue.read_bytes()
        old = dict(self.cfg)
        for change in (dict(rooms=['test-room','other']),dict(restrict=[]),dict(scope='new'),
                       dict(corp='other'),dict(rooms=[],all_api=True)):
            with self.subTest(change=change):
                with self.assertRaisesRegex(Invalid,'NEW_WORKSPACE_REQUIRED'):
                    start.bind(self.home,dict(old,**change),'snapshot',old)
        with self.assertRaisesRegex(Invalid,'NEW_WORKSPACE_REQUIRED'):
            start.bind(self.home,old,'live',old)
        self.assertEqual(self.queue.read_bytes(),before)

    def legacy_state(self):
        self.export(event(1))
        self.sync()
        self.review(1)
        save(self.home/'.binding',digest(['snapshot',clean.profile(self.cfg)]))
        saved = parse(self.queue.read_bytes())
        saved['queue'].pop('policy')
        saved.pop('checksum')
        saved['checksum']=digest(saved)
        save(self.queue,saved)

    def test_upgrade_old_workspace_without_changing_config(self):
        self.legacy_state()
        self.assertEqual(self.sync()['reviewed'],{'follow_up':1})
        self.assertIn('policy', self.doc())
        self.cfg['signals']={'extra':['no-match']}
        self.approve()
        self.assertEqual(self.sync()['reviewed'],{'follow_up':1})

    def test_upgrade_checks_entire_previous_profile(self):
        self.legacy_state()
        prior = dict(self.cfg)
        old=self.queue.read_bytes()
        self.cfg['signals']={'other':['no-match']}
        self.approve()
        for fake in (None, self.cfg, dict(prior, restrict=[])):
            with self.assertRaisesRegex(Invalid,'NEW_WORKSPACE_REQUIRED'):
                self.sync(previous_cfg=fake)
            self.assertEqual(old,self.queue.read_bytes())
        self.assertEqual(self.sync(previous_cfg=prior)['reviewed'],{'follow_up':1})
        self.assertEqual(self.sync()['changes'],{})

    def test_waivers_survive_keyword_only_edit(self):
        self.export(event(1,kind='file',value={'sdkfileid':'never'}))
        self.sync()
        row=next(iter(self.doc()['records'].values()))
        waiver=self.root/'waivers.json'
        save(waiver,dict(profile=clean.profile(self.cfg),waived=[[1,*row['refs'][0]]]))
        self.assertEqual(self.sync(waivers=waiver)['attachments']['waived'],1)
        self.cfg['signals']={'tag':['check']}
        self.approve()
        self.assertEqual(self.sync()['attachments']['waived'],1)
        self.assertEqual(self.sync()['attachments']['actionable'],0)


if __name__ == '__main__':
    unittest.main()
