"""Synthetic checks for context links. No credentials, media downloads or network."""
import copy
import json
import unittest

from archive import digest
from context_signals import build


class ContextSignals(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(corp='sample-tenant', all_api=True,
                        signals={'invoice': ['synthetic trigger'], 'stock': ['synthetic item']})
        self.messages = {}
        self.rows = {}

    def add(self, seq, status='candidate', tags=(), text='收到', kind='text',
            room='demo-room', sender='Alice', recipients=None, offset=0, **extra):
        mid = 'id-' + str(seq)
        msg = {'from': sender, 'tolist': ['Bob'] if recipients is None else recipients,
               'roomid': room, 'msgtype': kind, 'msgtime': 1700000000000 + offset,
               'msgid': mid, kind: {'content': text} if kind == 'text' else {}, **extra}
        self.messages[mid] = (seq, msg)
        key = digest([self.cfg['corp'], mid])
        self.rows[key] = dict(status=status, signals=list(tags))
        return key

    def links(self):
        return build(self.cfg, self.messages, self.rows)

    def test_prior_batch_and_late_media(self):
        source = self.add(1, tags=['invoice'], text='synthetic trigger')
        self.assertEqual(self.links(), {})
        target = self.add(2, status='waiting_media', kind='image')
        expected = {target: [dict(key=source, signals=['invoice'])]}
        self.assertEqual(self.links(), expected)
        self.rows[target]['status'] = 'read_media'
        self.assertEqual(self.links(), expected)

    def test_adjacent_sources_in_real_order_and_no_private_text(self):
        last = self.add(9, tags=['stock', 'invoice'], text='synthetic item and synthetic trigger')
        target = self.add(6, status='read_media', kind='file')
        first = self.add(1, tags=['stock'], text='synthetic item')
        before = copy.deepcopy([self.cfg, self.messages, self.rows])
        links = self.links()
        self.assertEqual(links, {target: [dict(key=first, signals=['stock']),
                                          dict(key=last, signals=['invoice', 'stock'])]})
        self.assertEqual(before, [self.cfg, self.messages, self.rows])
        for sensitive in ('synthetic', 'Alice', 'Bob', 'demo-room', 'sample-tenant', 'id-'):
            self.assertNotIn(sensitive, json.dumps(links))

    def test_signal_added_removed_or_disabled(self):
        source = self.add(1, text='synthetic trigger')
        reply = self.add(2, text=' ＯＫ！ ')
        self.assertEqual(self.links(), {})
        self.rows[source]['signals'] = ['invoice']
        self.assertEqual(self.links(), {reply: [dict(key=source, signals=['invoice'])]})
        self.cfg['signals'] = {}
        self.assertEqual(self.links(), {})
        self.cfg['signals'] = {'invoice': ['other']}
        self.rows[source]['signals'] = []
        self.assertEqual(self.links(), {})

    def test_never_infer_multi_domain_acknowledgment(self):
        a = self.add(1, tags=['stock'])
        reply = self.add(2)
        b = self.add(3, tags=['stock'])
        self.assertEqual([r['key'] for r in self.links()[reply]], [a, b])
        self.rows[b]['signals'] = ['invoice']
        self.assertNotIn(reply, self.links())
        self.rows[b]['signals'] = ['stock']
        self.rows[reply]['signals'] = ['invoice']
        self.assertNotIn(reply, self.links())

    def test_no_chained_hints_or_partial_reply_match(self):
        self.add(1, tags=['invoice'])
        first = self.add(2)
        self.add(3, text='收到后请联系')
        self.add(4, text='普通文本')
        self.add(5, kind='image', status='read_media')
        self.assertEqual(set(self.links()), {first})

    def test_blocked_messages_occupy_slots(self):
        self.add(1, tags=['invoice'])
        self.add(2, status='restricted')
        self.add(3, status='withdrawn')
        within = self.add(4)
        self.add(5, kind='voice', status='read_media')
        self.assertEqual(set(self.links()), {within})

    def test_clock_boundaries_and_missing_time(self):
        self.add(1, tags=['stock'])
        reply = self.add(2, offset=300000)
        image = self.add(3, offset=-1800000, kind='image', status='read_media')
        self.assertEqual(set(self.links()), {reply, image})
        self.messages['id-2'][1]['msgtime'] += 1
        self.messages['id-3'][1]['msgtime'] -= 1
        self.assertEqual(self.links(), {})
        self.messages['id-2'][1]['msgtime'] = 0
        self.messages['id-3'][1]['msgtime'] = 0
        self.messages['id-1'][1]['msgtime'] = 1
        self.assertEqual(self.links(), {})

    def test_private_recall_and_compound_do_not_provide_or_receive_labels(self):
        source = self.add(1, tags=['invoice'])
        target = self.add(2)
        for status in ('restricted', 'withdrawn', 'out_of_scope', 'unknown',
                       'recall_pending', 'recall_conflict', 'recall'):
            with self.subTest(status=status):
                self.rows[source]['status'] = status
                self.assertEqual(self.links(), {})
                self.rows[source]['status'] = 'candidate'
                self.rows[target]['status'] = status
                self.assertEqual(self.links(), {})
                self.rows[target]['status'] = 'candidate'
        for kind in ('chatrecord', 'mixed', 'note'):
            self.messages['id-1'][1]['msgtype'] = kind
            self.assertEqual(self.links(), {})
            self.messages['id-1'][1]['msgtype'] = 'text'
            self.add(2, kind=kind, status='read_media')
            self.assertEqual(self.links(), {})
            self.add(2)

    def test_tenants_groups_and_direct_pairs(self):
        self.add(1, tags=['stock'], room='')
        recipient = self.add(2, room='', sender='Bob', recipients=['Alice'])
        self.add(3, room='', recipients=['Carol'])
        self.add(4, room='Alice|Bob')
        self.add(5, room='first', tags=['invoice'])
        self.add(6, room='second')
        self.add(7, room='first', corp='foreign')
        self.assertEqual(set(self.links()), {recipient})

    def test_bad_recipients_and_separator_collisions(self):
        self.add(1, room='', tags=['invoice'], sender='one|two', recipients=['three'])
        self.add(2, room='', sender='one', recipients=['two|three'])
        for i, recipients in enumerate([[], ['Bob', 'Carol'], ['Alice'], [' ']], 2):
            self.add(i*2, tags=['invoice'], room='', recipients=recipients)
            self.add(i*2+1, room='', recipients=recipients)
        self.assertEqual(self.links(), {})


if __name__ == '__main__':
    unittest.main()
