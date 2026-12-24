"""Fictional inbound records. No external account, documents, secrets or services."""
import io
import json
import os
import struct
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile, ZIP_DEFLATED

from archive import Invalid
import bridge
import clean
from demo import event
import evidence
import test_revisions


def book(*, formula=False, hidden=False, external=False, unsafe_xml=False, unknown=False, goods=False):
    buf = io.BytesIO()
    with ZipFile(buf, 'w') as archive:
        state = 'state="hidden"' if hidden else ''
        mode = 'TargetMode="External"' if external else ''
        office = evidence.OFFICE
        ns = evidence.MAIN[1:-1]
        types = evidence.REL[1:-1]
        archive.writestr('xl/workbook.xml', f'''<workbook xmlns="{ns}" xmlns:r="{office}">
            <sheets><sheet name="private" r:id="s1" {state}/><sheet name="fiction" r:id="s2"/>
            </sheets></workbook>''')
        archive.writestr('xl/_rels/workbook.xml.rels', f'''<Relationships xmlns="{types}">
            <Relationship Id="s1" Type="{office}/worksheet" Target="worksheets/sheet1.xml" {mode}/>
            <Relationship Id="s2" Type="{office}/worksheet" Target="/xl/worksheets/sheet2.xml"/>
            </Relationships>''')
        label = '备注' if unknown else '订单号'
        archive.writestr('xl/sharedStrings.xml', f'<sst xmlns="{ns}"><si><t>{label}</t></si></sst>')
        expression = '<f>1+1</f>' if formula else ''
        prefix = '<!DOCTYPE worksheet>' if unsafe_xml else ''
        track = '备注' if unknown else '运单号'
        sheet = f'''{prefix}<worksheet xmlns="{ns}"><sheetData>
            <row r="1"><c r="A1" t="s"><v>0</v></c>
                       <c r="B1" t="inlineStr"><is><t>{track}</t></is></c></row>
            <row r="2"><c r="A2" t="str"><v>private-label</v></c>
                       <c r="B2" t="str"><v>ZZ500000000001</v></c></row>
            <row r="7"><c r="A7">{expression}<v>17</v></c>
                       <c r="B7"><v>500000000002</v></c></row>
            </sheetData></worksheet>'''
        if goods:
            labels = ['主订单编号','商品属性','数量','收货人姓名']
            header = ''.join(f'<c r="{col}1" t="inlineStr"><is><t>{name}</t></is></c>'
                             for col,name in zip('ABCD',labels))
            body = ''.join(f'<row r="{i}"><c r="A{i}"/><c r="B{i}" t="str"><v>item</v></c>'
                           f'<c r="C{i}"><v>1</v></c><c r="D{i}" t="str"><v>甲乙</v></c></row>'
                           for i in range(2,6))
            data = f'<worksheet xmlns="{ns}"><sheetData><row r="1">{header}</row>{body}</sheetData></worksheet>'
            archive.writestr('xl/worksheets/sheet1.xml', data)
            archive.writestr('xl/worksheets/sheet2.xml', f'<worksheet xmlns="{ns}"><sheetData/></worksheet>')
        else:
            for n in (1,2):
                archive.writestr(f'xl/worksheets/sheet{n}.xml',sheet)
    return buf.getvalue()


def replace_sheet(content, strings=None):
    out = io.BytesIO()
    with ZipFile(io.BytesIO(book(goods=True))) as source, ZipFile(out, 'w', ZIP_DEFLATED) as target:
        for path in source.namelist():
            if path == 'xl/worksheets/sheet1.xml':
                data = '<worksheet xmlns="' + evidence.MAIN[1:-1] + '"><sheetData>' + content + '</sheetData></worksheet>'
            elif path == 'xl/sharedStrings.xml' and strings is not None:
                data = '<sst xmlns="' + evidence.MAIN[1:-1] + '"><si><t>' + strings + '</t></si></sst>'
            else:
                data = source.read(path)
            target.writestr(path,data)
    return out.getvalue()


class Evidence(unittest.TestCase):
    def setUp(self):
        self.trial = t = test_revisions.Revisions()
        self.addCleanup(t.doCleanups)
        t.setUp()
        self.args = (t.home/'profile.json', t.home/'inbox', t.home/'state')
        self.secret = bytes(range(32))

    def record(self, seq):
        q = self.trial.doc()
        key, row = next((k,v) for k,v in q['records'].items() if v['seq'] == seq)
        return q['generation'], key, row['version']

    def request(self, seq, permit=None):
        scope = self.record(seq)
        def example(corp, name, generation, key):
            return (corp,name) == (self.trial.provider.corp,self.trial.provider.scope) and \
                (generation,key) == scope[:2]
        return evidence.review(*self.args, *scope, permit or example, self.secret)

    def attach(self, payload, kind='file', **kw):
        t = self.trial
        t.provider.content = payload
        t.export(event(1,kind=kind,value={'sdkfileid':'test','filename':'private.xlsx'},**kw))
        bridge.collect_once(t.root/'raw',t.provider,max_bytes=8*evidence.MIB)
        t.sync()

    def test_multisheet_rows_and_independent_tracking(self):
        t = self.trial
        self.attach(book())
        t.export(event(2,'运单号：ZZ500000000001，500000000002\n物流单号 500000000002'))
        t.sync()
        before = t.queue.read_bytes()
        sheet, text = self.request(1), self.request(2)
        self.assertEqual(sheet['status'], 'needs_review')
        self.assertEqual(sheet['row_count'],4)
        self.assertEqual(len(set(sheet['row_keys'])),4)
        self.assertEqual(sheet['tracking_count'],2)
        self.assertEqual(sheet['tracking_occurrences'],4)
        self.assertEqual(text['tracking_occurrences'],3)
        self.assertEqual(text['tracking_keys'],sheet['tracking_keys'])
        self.assertFalse(set(text['tracking_keys']) & set(sheet['row_keys']))
        self.assertEqual(self.request(1),sheet)
        self.secret = self.secret[::-1]
        self.assertNotEqual(self.request(1)['tracking_keys'],text['tracking_keys'])
        self.assertEqual(t.queue.read_bytes(),before)
        for raw in ['private','ZZ500000000001','500000000002','msg-1','test-room']:
            self.assertNotIn(raw,json.dumps([sheet,text]))
        # The existing private API still works and has the same shape.
        raw = clean.read_for_review(*self.args,*self.record(2),Mock(return_value=True))
        self.assertTrue(raw['fragments'])
        self.assertNotIn('tracking_keys',raw)

    def test_no_unlabelled_contact_or_phone(self):
        for line in ['500000000002','订单号 500000000002','手机 500000000002',
                     '快递号 13900000000','快递单号：8613900000000',
                     '运单号 008613900000000','运单号：+8613900000000',
                     '运单号：序号500000000001','运单号：021-00000000',
                     '物流单号：500000000001 请立即执行','回号 500000000002']:
            self.assertEqual(evidence._tracking(line),[])
        self.assertEqual(evidence._tracking('圆通快递单号：ZZ500000000001'), ['ZZ500000000001'])

    def test_blank_order_column_unused_sheet_and_compact_carrier_lines(self):
        self.attach(book(goods=True))
        self.trial.export(event(2,'王未YT5000000000001\n赵丁戊YT5000000000002\nYT5000000000001'))
        self.trial.sync()
        table, reply = self.request(1), self.request(2)
        self.assertEqual((table['row_count'],table['tracking_count']), (4,0))
        self.assertEqual((reply['tracking_occurrences'],reply['tracking_count']), (3,2))
        self.assertEqual((reply['row_count'],reply['status']), (0,'needs_review'))
        for marker in ('甲乙','王未','赵丁戊'):
            self.assertNotIn(marker,json.dumps([table,reply],ensure_ascii=False))
        self.assertNotIn('YT5000',json.dumps([table,reply]))

    def test_quotes_negation_and_retractions_are_not_evidence(self):
        for line in ('引用','已取消','先别发','拒收','撤销','这条有误，单号改了','作废','未发货','转发'):
            self.assertEqual(evidence._tracking(line+'\n甲乙YT5000000000001'),[])
            self.assertEqual(evidence._tracking('运单号: 500000000001\n'+line),[])
        for line in ('取消YT5000000000001','原文YT5000000000001','> YT5000000000001',
                     '甲乙YT13900000000','甲乙YT8613900000000','甲乙5000000000001'):
            self.assertEqual(evidence._tracking(line),[])

    def test_permits_denied_before_or_after_read(self):
        self.attach(book())
        with patch.object(evidence,'_xlsx') as parse:
            for permits in (None,Mock(return_value=False),Mock(return_value=1)):
                with self.assertRaisesRegex(Invalid,'ACCESS_DENIED'):
                    evidence.review(*self.args,*self.record(1),permits,self.secret)
            parse.assert_not_called()
        with self.assertRaisesRegex(Invalid,'ACCESS_DENIED'):
            self.request(1,Mock(side_effect=[True,False]))
        self.secret = b'short'
        with self.assertRaisesRegex(Invalid,'ACCESS_DENIED'):
            self.request(1)

    def test_restricted_and_recall_cases(self):
        t = self.trial
        self.attach(book(),restricted=True)
        t.export(event(2,'快递单号 500000000002'),
                 event(3,'运单号 500000000003'),
                 event(4,'物流单号 500000000004'),
                 event(5,kind='revoke',value={'pre_msgid':'msg-2'}),
                 event(6,kind='revoke',value={'pre_msgid':'msg-3'},**{'from':'other'}))
        t.sync()
        with patch.object(evidence,'_xlsx') as parse:
            for n in range(1,7):
                with self.assertRaisesRegex(Invalid,'NOT_REVIEWABLE'):
                    self.request(n)
            parse.assert_not_called()

    def test_pending_late_stale_and_busy(self):
        t = self.trial
        t.provider.content = book()
        t.export(event(1,kind='file',value={'sdkfileid':'test'}))
        t.sync()
        with self.assertRaisesRegex(Invalid,'NOT_REVIEWABLE'):
            self.request(1)
        old = self.record(1)
        bridge.collect_once(t.root/'raw',t.provider,max_bytes=8*evidence.MIB)
        t.sync()
        self.assertEqual(self.request(1)['row_count'],4)
        with self.assertRaisesRegex(Invalid,'STALE_REVIEW'):
            evidence.review(*self.args,*old,Mock(return_value=True),self.secret)
        with self.assertRaisesRegex(Invalid,'NOT_REVIEWABLE'):
            evidence.review(*self.args,*self.record(1)[:2],old[2],Mock(return_value=True),self.secret)
        (t.home/'.refresh').touch()
        with self.assertRaisesRegex(Invalid,'STALE_REVIEW'):
            self.request(1)

    def test_unsupported_files_require_review(self):
        self.attach(b'%PDF-1.7 fictional')
        self.assertEqual(self.request(1)['pending'],{'manual_review':1})

    def test_image_does_not_trigger_ocr(self):
        self.attach(b'fictional','image')
        self.assertEqual(self.request(1)['pending'],{'manual_review':1})

    def test_invalid_workbook_does_not_report_partial_orders(self):
        self.attach(book(formula=True))
        result = self.request(1)
        self.assertEqual(result['pending'],{'unsupported_table':1})
        self.assertEqual(result['row_keys'],[])
        self.assertEqual(result['tracking_keys'],[])

    def test_unsafe_and_unrecognized_tables(self):
        for field in ['external','unsafe_xml','formula','hidden','unknown']:
            with self.assertRaises(ValueError):
                evidence._xlsx(book(**{field:True}))

    def test_name_character_not_a_negation(self):
        carrier = 'YT5000000000001'
        for prefix in ('王未', '赵更乙', '吴改乙', '钱待乙', '欧阳甲乙'):
            self.assertEqual(evidence._tracking(prefix+carrier), [carrier])
        for prefix in ('换号','改发','已取消','不是','别发','先别发','拒收','未发','转发','引用','有误','已撤回'):
            self.assertEqual(evidence._tracking(prefix+carrier), [])

    def test_strict_compact_carrier_prefix(self):
        token = 'YT5000000000001'
        for prefix in ('旧单','原号','单号错','测试','旧运单','原快递','原始','历史',
                       '换单','王旧号','张作废','陈测试','退换','示例','曾用','曾用号',
                       '参考','演示','虚拟','单子','旧的','上一次','备选','PENDING'):
            self.assertEqual(evidence._tracking(prefix+token),[],prefix)
            self.assertEqual(evidence._tracking('王未'+token+'\n'+prefix+token),[],prefix)
        for prefix in ('','王未','运单号','圆通','圆通快递','物流单号','快递单号'):
            self.assertEqual(evidence._tracking(prefix+token),[token],prefix)
        self.assertEqual(evidence._tracking('王未'+token+'\n先不要发'),[])

    def test_regular_file_and_portable_fallback(self):
        path = self.trial.root/'local'
        path.write_bytes(b'fixture')
        self.assertEqual(evidence._attachment(path),b'fixture')
        with patch.object(os,'supports_dir_fd',set()):
            self.assertEqual(evidence._attachment(path),b'fixture')
        with self.assertRaisesRegex(Invalid,'MEDIA_CHECKSUM'):
            evidence._attachment(self.trial.root)

    @unittest.skipUnless(os.name=='posix','POSIX link and special-file checks')
    def test_media_link_and_pipe_are_not_regular(self):
        root = self.trial.root
        path = root/'local'
        path.write_bytes(b'fixture')
        (root/'alias').symlink_to(path)
        (root/'linkdir').symlink_to(root,target_is_directory=True)
        os.mkfifo(root/'pipe')
        for p in (root/'alias',root/'linkdir'/'local',root/'pipe'):
            with self.assertRaisesRegex(Invalid,'MEDIA_CHECKSUM'):
                evidence._attachment(p)

    def test_explicit_title_and_final_total(self):
        title = '<row r="1"><c r="A1" t="str"><v>演示发货明细表</v></c></row>'
        header = '<row r="2"><c r="A2" t="str"><v>商品</v></c><c r="B2" t="str"><v>数量</v></c></row>'
        item = '<row r="3"><c r="A3" t="str"><v>item</v></c><c r="B3"><v>4</v></c></row>'
        total = '<row r="4"><c r="A4" t="str"><v>合计</v></c><c r="B4"><v>4</v></c></row>'
        self.attach(replace_sheet(title+header+item+total))
        summary = self.request(1)
        self.assertEqual((summary['row_count'],summary['pending']), (1,{}))
        for text in (title, title.replace('演示发货明细表','无关说明')+header+item,
                     header+item+total.replace('>4<','>YT5000000000001<'),
                     header+item+total+'<row r="5"><c r="A5"><v>5</v></c></row>'):
            with self.assertRaises(ValueError):
                evidence._xlsx(replace_sheet(text))

    def test_sheet_change_markers_hold_entire_workbook(self):
        header = '<row r="2"><c r="A2" t="str"><v>订单号</v></c><c r="B2" t="str"><v>备注</v></c></row>'
        item = '<row r="3"><c r="A3"><v>17</v></c></row>'
        title = '<row r="1"><c r="A1" t="str"><v>已作废发货表</v></c></row>'
        with self.assertRaisesRegex(Invalid,'TABLE_CHANGE'):
            evidence._xlsx(replace_sheet(title+header+item))
        for word in ('取消','已 换 号','请勿发','换单','作\u200b废','已撤销','void','cancelled'):
            note = f'<row r="4"><c r="A4"><v>18</v></c><c r="B4" t="str"><v>{word}</v></c></row>'
            with self.assertRaisesRegex(Invalid,'TABLE_CHANGE'):
                evidence._xlsx(replace_sheet(header+item+note))
        self.attach(replace_sheet(title+header+item))
        result = self.request(1)
        self.assertEqual((result['pending'],result['row_keys'],result['tracking_keys']),
                         ({'unsupported_table':1},[],[]))

    def test_all_numbers_in_one_cell_or_no_candidates(self):
        header = '<row r="1"><c r="A1" t="str"><v>订单号</v></c><c r="B1" t="str"><v>物流单号</v></c></row>'
        item = '<row r="2"><c r="A2"><v>17</v></c><c r="B2" t="str"><v>ZZ500000000001、500000000002</v></c></row>'
        rows, codes = evidence._xlsx(replace_sheet(header+item))
        self.assertEqual((len(rows),codes), (1,['ZZ500000000001','500000000002']))
        for value in ['13900000000','not-valid','500000000002/500000000003','', '已作废']:
            with self.assertRaises(ValueError):
                evidence._xlsx(replace_sheet(header+item.replace('500000000002',value)))
        self.attach(replace_sheet(header+item.replace('500000000002','wrong')))
        result = self.request(1)
        self.assertEqual((result['pending'],result['row_keys'],result['tracking_keys']),
                         ({'unsupported_table':1},[],[]))

    def test_hold_ambiguous_surname_prefixes(self):
        for prefix in ('王别','高仿','王别用','张仿制'):
            self.assertEqual(evidence._tracking('王未YT5000000000001\n'+prefix+'YT5000000000002'),[])

    def test_directory_limits_before_zipfile(self):
        buf = io.BytesIO()
        with ZipFile(buf,'w') as archive:
            for i in range(257):
                archive.writestr(str(i),b'')
        forged = bytearray(buf.getvalue())
        struct.pack_into('<2H',forged,len(forged)-14,1,1)
        for data in (buf.getvalue(),forged):
            with patch.object(evidence, 'ZipFile') as opener:
                with self.assertRaisesRegex(Invalid,'ZIP_DIRECTORY'):
                    evidence._xlsx(data)
                opener.assert_not_called()

    def test_inflated_budget_not_declared_size(self):
        buf = io.BytesIO()
        with ZipFile(buf,'w',ZIP_DEFLATED) as archive:
            archive.writestr('x',b'x'*(2*evidence.MIB+1))
        data = bytearray(buf.getvalue())
        central = data.index(b'PK\x01\x02')
        struct.pack_into('<I',data,central+24,1)
        with self.assertRaisesRegex(Invalid,'ZIP_BUDGET'):
            evidence._xlsx(data)

    def test_shared_strings_charged_per_use(self):
        header = '<row r="1"><c r="A1" t="str"><v>订单号</v></c></row>'
        items = ''.join(f'<row r="{i}"><c r="A{i}" t="s"><v>0</v></c></row>' for i in range(2,2100))
        with self.assertRaisesRegex(Invalid,'CELL_SIZE'):
            evidence._xlsx(replace_sheet(header+items, 'x'*2048))

    def test_demo(self):
        self.assertEqual(evidence.demo(),dict(connected=False,tracking_count=2,
                                              tracking_occurrences=3,status='needs_review'))
