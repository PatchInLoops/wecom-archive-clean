"""Synthetic typed-message and reference-level regression checks."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from archive import Invalid, media_id, parse, parts_for, save
from bridge import backfill, get_one_media, publish, pull_one
from clean import profile, run
from demo import Fictional, event, profile as sample


class Occurrences(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.raw, self.state = self.home/'raw', self.home/'state'
        self.config = self.home/'cfg.json'
        self.waivers = self.home/'exemption.json'
        save(self.config, sample())
        self.p = Fictional([])
        self.image = dict(type='ChatRecordImage', content=json.dumps({'sdkfileid':'asset'}))
        self.ident = media_id(self.p.corp,'msg-2','asset')
        self.ref = [2,'chatrecord.item[0].content','image',self.ident]

    def ingest(self, *events):
        self.p.events.extend(events)
        pull_one(self.raw, self.p)

    def check(self, refs=None):
        if refs is not None:
            save(self.waivers, dict(profile=profile(sample()), waived=refs))
        return run(self.config, publish(self.raw,self.p), self.state,
                   waivers=self.waivers if refs is not None else None)

    def two_occurrences(self):
        self.ingest(event(2,kind='chatrecord',value=dict(item=[self.image]*2)))

    def test_waiver_matches_one_reference_only_and_receipt_supersedes_it(self):
        self.two_occurrences()
        status = self.check([self.ref])
        self.assertEqual(status['statuses'],{'waiting_media':1})
        self.assertEqual(status['attachments']['waived'],1)
        self.assertEqual(status['attachments']['actionable'],1)
        self.assertEqual(status['attachments']['missing'],2)
        self.assertEqual(self.check()['attachments'],status['attachments'])
        self.assertEqual(self.check([])['attachments']['actionable'],2)
        self.check([self.ref])
        get_one_media(self.raw,self.p,self.ident,1024)
        result = self.check()
        self.assertEqual(result['source_seq'],2)
        self.assertEqual(result['attachments']['received'],2)
        self.assertEqual(result['attachments']['distinct_sha256'],1)
        self.assertEqual(result['attachments']['waived'],0)
        self.assertEqual(result['statuses'],{'read_media':1})

    def test_wrong_or_duplicate_exemption_denied(self):
        self.two_occurrences()
        for index, changed in enumerate((3,'chatrecord.item[3].content','file','other-id')):
            ref = list(self.ref)
            ref[index] = changed
            with self.assertRaisesRegex(Invalid,'WAIVER_NOT_FOUND'):
                self.check([ref])
        with self.assertRaisesRegex(Invalid,'WAIVER_FORMAT'):
            self.check([self.ref,self.ref])
        self.assertFalse((self.state/'queue.json').exists())

    def test_note_inside_mixed_with_bad_sibling(self):
        items = [dict(msg_type='file',content='broken'),
                 dict(msg_type='image',content=dict(sdkfileid='asset'))]
        note = dict(type='note',content=json.dumps(dict(info=dict(items=items))))
        self.ingest(event(2,kind='mixed',value=dict(item=[note])))
        get_one_media(self.raw,self.p,self.ident,1024)
        result = self.check()
        self.assertEqual(result['statuses'], {'unknown':1})
        self.assertEqual(result['attachments']['received'],1)
        self.assertEqual(result['attachments']['parse_issues'],1)
        records = parse((self.state/'queue.json').read_bytes())['queue']['records']
        record = next(iter(records.values()))
        self.assertEqual(record['refs'][0][0], 'mixed.item[0].content.info.items[1].content')
        self.assertNotIn('broken', str(record))

    def test_text_and_unparsed_objects_do_not_create_candidates_or_files(self):
        items = [dict(type=k,content=' ') for k in ['link','location','card','weapp','text']]
        items.append(dict(type='text',content='{"sdkfileid":"never-fetch"}'))
        self.ingest(*(event(n,kind='mixed',value=dict(item=[part])) for n,part in enumerate(items,10)))
        result = self.check()
        self.assertEqual(result['statuses'],{'unknown':len(items)})
        self.assertEqual(result['attachments']['occurrences'],0)
        raw = event(1,text='{"sdkfileid":"never-fetch"}')['decrypted']
        self.assertFalse(parts_for(raw)['media'])

    def test_undeclared_gap_without_cursor_change(self):
        self.two_occurrences()
        with closing(sqlite3.connect(self.raw/'raw.sqlite')) as db:
            db.execute('DELETE FROM media')
            db.commit()
        report = self.check()
        self.assertEqual(report['attachments']['unregistered'],2)
        self.assertEqual(report['attachments']['actionable'],2)
        self.assertEqual(backfill(self.raw,self.p)['registered'],1)
        after = self.check()
        self.assertEqual(after['source_seq'],report['source_seq'])
        self.assertEqual(after['attachments']['unregistered'],0)
        self.assertEqual(after['attachments']['missing'],2)

    def test_source_native_size_checked_again_at_receipt(self):
        self.ingest(event(2,kind='file',value={'sdkfileid':'asset'}))
        get_one_media(self.raw,self.p,self.ident,1024)
        with closing(sqlite3.connect(self.raw/'raw.sqlite')) as db:
            row = parse(db.execute('SELECT payload FROM messages').fetchone()[0])
            row['file']['filesize'] = len(self.p.content) + 1
            db.execute('UPDATE messages SET payload=?', (json.dumps(row),))
            db.commit()
        with self.assertRaisesRegex(Invalid, 'MEDIA_SIZE_MISMATCH'):
            self.check()
        self.assertFalse((self.state/'queue.json').exists())

    def test_ordinary_extra_types(self):
        for kind in ('emotion','meeting_voice_call','voip_doc_share'):
            item=event(1,kind=kind,value={'sdkfileid':'asset'})
            self.assertEqual(parts_for(item['decrypted'])['media'][0]['_path'],kind)
