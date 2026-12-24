"""On-demand, local review hints. No queue edits, raw results, exports or network."""
import hashlib
import hmac
import io
import json
import os
import re
import stat
import struct
import sys
import zlib
import unicodedata
from collections import Counter
from contextlib import ExitStack
from xml.etree import ElementTree as ET
from zipfile import ZipFile

import clean
from archive import HEX, encode, require

# Conservative limits for small, ordinary OOXML order sheets. No disk extraction.
MIB = 1024 * 1024
MAIN = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
OFFICE = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
REL = '{http://schemas.openxmlformats.org/package/2006/relationships}'
TRACKING = {'运单号', '快递单号', '物流单号', '快递号', '运单编号', 'tracking number', 'tracking no'}
ORDER = {'主订单编号', '主订单号', '订单号', '订单编号', '平台订单号', '原始单号', '订单编码', 'order id', 'order number'}
GOODS = {'商品属性', '规格', '商品规格', '货号', '商品名称', '品名', '商品', '产品名称', '商品编码', 'sku', 'product'}
QUANTITY = {'数量', '发货数量', '件数', 'qty', 'quantity'}
LABEL = re.compile(
    r'^(?:(?:顺丰|圆通|申通|中通|韵达|京东|极兔|邮政|EMS|德邦)(?:速运|物流|快递)?'
    r'(?:运单号|快递单号|单号|回号|物流单号)?|运单号|快递单号|物流单号|快递号|Tracking (?:number|no\.?))'
    r'\s*[:：]?\s*(.*)$', re.I | re.ASCII)


def _number(value):
    # Require a full token. Exclude 11-digit numbers, international phone
    # prefixes and long numeric account-like strings, even in labelled fields.
    value = value.upper()
    if re.fullmatch(r'(?:[A-Z]{0,4})(?:0?1[3-9]|0{0,2}861[3-9])[0-9]{9}', value):
        return False
    return bool(re.fullmatch(r'(?:[A-Z]{1,4})?[0-9]{12,15}', value))


# A prefix identifies a carrier format, never an assignee. Negations, changes
# and quotes invalidate extraction for the entire message, not just one line.
AMBIGUOUS = re.compile(
    r'否|不|没|无|未|废|错|取消|撤|勿|禁|暂|停|退|更|改|拒|别|待|失效|误|作罢|过期|'
    r'引用|回复|转发|原文|旧号|样例|示例|示意|假|[「」『』“”‘’"<>?]|'
    r'\b(?:not|never|cancel\w*|void|invalid|quote\w*|example)\b', re.I)
# A compact prefix has to look like a name, not just any two to four
# characters. This deliberately misses uncommon names. Never retain this text.
SURNAMES = frozenset(
    '王李张刘陈杨黄赵吴周徐孙马朱胡郭何林罗高郑梁谢宋唐许邓冯韩曹曾彭萧蔡潘田董袁'
    '于余叶蒋杜苏魏程吕丁沈任姚卢姜崔钟谭陆汪范金石廖贾夏韦方侯邹熊孟秦白江阎薛尹'
    '段雷黎史龙陶贺顾毛郝龚邵万钱严覃武戴莫孔向汤安倪温易常牛乔赖文施洪俞傅'
    '尤窦章鲁昌苗凤花郦衡邱盛邢裴景兰阮庄翟齐伍穆肖鲍凌')
DOUBLE_SURNAMES = ('欧阳','司马','上官','诸葛','夏侯','司徒','慕容')
BLOCK_PREFIX = re.compile(
    r'[单号撤废错误消勿禁停退拒否不没无换旧寄件货发收假删递运测验例引复转签库邮样别仿]|'
    r'改[成用为给]|更正|变更|替代|代替|历史|以前|之前|曾用|上次|前次|原来|原始|'
    r'过期|作罢|失效|忽略|备选|暂缓|暂停|保留|预览|演示|模拟|虚拟|'
    r'参考|示意|提醒|注意|补录|重填|备用|临时|'
    r'待[查核定]|未[经核]|原文|作答|已改|调整|更新|纠正')
CARRIER_ID = re.compile(r'([\u3400-\u9fff]{2,4})?\s*(YT[0-9]{13})', re.I | re.ASCII)


def _tracking(text):
    text = unicodedata.normalize('NFKC', text)
    numbers = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        # Give a full explicit label priority over the short-name heuristic.
        match = LABEL.fullmatch(line)
        if match and not AMBIGUOUS.search(line):
            parts = re.split(r'[\s,;、]+', match[1].strip())
            if parts and all(_number(x) for x in parts):
                numbers.extend(x.upper() for x in parts)
                continue
        carrier = CARRIER_ID.fullmatch(line)
        if carrier and _number(carrier[2]):
            prefix = carrier[1] or ''
            if prefix:
                name_shape = ((prefix[0] in SURNAMES and len(prefix) in (2,3)) or
                              (prefix.startswith(DOUBLE_SURNAMES) and len(prefix) in (3,4)))
                if not name_shape or BLOCK_PREFIX.search(prefix) or AMBIGUOUS.match(prefix):
                    return []
            numbers.append(carrier[2].upper())
            continue
        # A neighbouring instruction could negate the entire list.
        return []
    return numbers


def _directory(data):
    """Count central records before ZipFile allocates entries. No ZIP64 or comments."""
    end = len(data) - 22
    require(0 < end and len(data) <= 4*MIB and data[end-20:end-16] != b'PK\x06\x07',
            'ZIP_SIZE')
    sig, disk, start, count, total, size, pos, comment = struct.unpack_from('<4s4H2IH',data,end)
    require(sig == b'PK\x05\x06' and disk == start == comment == 0
            and 0 < count == total <= 256 and pos+size == end and size <= 256*1024,
            'ZIP_DIRECTORY')
    for _ in range(count):
        require(pos+46 <= end and data[pos:pos+4] == b'PK\x01\x02','ZIP_DIRECTORY')
        pos += 46 + sum(struct.unpack_from('<3H', data, pos+28))
    require(pos == end, 'ZIP_DIRECTORY')
    return count


def _expanded(data, book, info, limit):
    """Bound actual output independently of an untrusted declared file size."""
    with book.open(info):  # Standard library checks the member name and local header.
        pass
    off = info.header_offset
    require(off >= 0 and off+30 <= len(data), 'ZIP_HEADER')
    start = off + 30 + sum(struct.unpack_from('<2H',data,off+26))
    stop = start + info.compress_size
    require(stop <= book.start_dir and info.compress_type in (0,8), 'ZIP_RANGE')
    inflate = zlib.decompressobj(-zlib.MAX_WBITS) if info.compress_type == 8 else None
    out = bytearray()
    for pos in range(start, stop, 32768):
        chunk = data[pos:min(pos+32768,stop)]
        if inflate is not None:
            chunk = inflate.decompress(chunk, limit-len(out)+1)
        require(len(out)+len(chunk) <= limit, 'ZIP_BUDGET')
        out.extend(chunk)
    require((inflate is None or (inflate.eof and not inflate.unused_data and not inflate.unconsumed_tail))
            and len(out) == info.file_size and zlib.crc32(out) == info.CRC, 'ZIP_CONTENT')
    return out


def _xml(parts, name, tag):
    data = parts.pop(name).decode('utf-8-sig')
    require('\x00' not in data and '<!' not in data, 'XML_UNSUPPORTED')
    root = ET.fromstring(data)
    require(root.tag == tag, 'XML_UNSUPPORTED')
    return root


def _text(element):
    require(element is not None, 'CELL_STRING')
    return ''.join(t.text or '' for t in element.iter(MAIN+'t'))


def _cells(row, number, shared, budget):
    values = {}
    for cell in row.findall(MAIN+'c'):
        pos = re.fullmatch(r'([A-Z]{1,3})([1-9][0-9]{0,6})', cell.get('r', ''))
        require(pos and int(pos[2]) == number and pos[1] not in values, 'CELL_POSITION')
        require(cell.find(MAIN+'f') is None, 'FORMULA')
        kind = cell.get('t', 'n')
        value = cell.findtext(MAIN+'v', '')
        if kind == 's':
            require(re.fullmatch('[0-9]{1,6}', value), 'STRING_INDEX')
            value = shared[int(value)]
        elif kind == 'inlineStr':
            value = _text(cell.find(MAIN+'is'))
        else:
            require(kind in ('n', 'str', 'b', 'd'), 'CELL_TYPE')
        # Shared strings are charged again on each reference, before normalization.
        budget['cells'] -= 1
        budget['characters'] -= len(value)
        require(len(value) <= 2048 and len(values) < 256 and budget['cells'] >= 0
                and budget['characters'] >= 0, 'CELL_SIZE')
        values[pos[1]] = unicodedata.normalize('NFKC', value).strip()
    return values


TITLE = re.compile(
    r'(?:.{0,48}(?:代发|发货|出货|出库|订单|配送|寄件|快递|物流|运单)'
    r'(?:信息|明细|清单|记录|汇总|列表|统计|数据|报表)?[表单]?|'
    r'(?:shipment|shipping|order|dispatch)(?:s| list| report)?)', re.I)


# Scan every populated cell (also title, remarks, unknown columns and totals)
# before taking any candidates from a sheet. A single conflict holds the book.
TABLE_CHANGE = re.compile(
    r'废|无效|失效|取消|撤|[换改](?:物流|快递|运)?[号单]|更换|变更|替换|重发|重寄|'
    r'重填|修订|修正|更正|错误|有误|填错|错号|改成|改为|改用|改发|旧号|旧单|原号|'
    r'退回|已退|退货|退款|暂停|暂缓|拦截|停发|停止|拒收|拒发|忽略|勿|禁止|'
    r'(?:不|别|未|没)(?:再|要|能|可|应|用|是|按|发|寄|算|走|有|收|出库|生效)|'
    r'cancel|void|invalid|withdraw|replace|retract|obsolete|do\s*not\s*ship|on\s*hold', re.I)


def _conflict(value):
    return TABLE_CHANGE.search(''.join(c for c in value if not c.isspace()
                                      and not unicodedata.category(c).startswith('C')))


def _table(sheet, name, shared, budget):
    rows, waybills = [], []
    columns = None
    title = footer = False
    last = 0
    for row in sheet.findall(MAIN+'sheetData/'+MAIN+'row'):
        number = int(row.attrib['r'])
        require(last < number <= 1048576 and row.get('hidden', '0') in ('0','false'), 'ROW_POSITION')
        last = number
        values = _cells(row, number, shared, budget)
        filled = [(col,v.casefold()) for col,v in values.items() if v]
        if not filled:
            continue
        require(not any(_conflict(v) for _,v in filled), 'TABLE_CHANGE')
        require(not footer, 'NOT_FINAL_TOTAL')
        if columns is None:
            headers = {v for col,v in filled}
            if headers & (TRACKING | ORDER) or (headers & GOODS and headers & QUANTITY):
                columns = dict(filled)
            else:
                require(not title and len(filled) == 1 and TITLE.fullmatch(filled[0][1]), 'UNKNOWN_TABLE')
                title = True
            continue
        if filled[0][1].rstrip(':') in ('合计','总计','total','grand total'):
            require(rows and columns.get(filled[0][0]) not in TRACKING and
                    all(columns.get(col) in QUANTITY and
                    re.fullmatch('[0-9]{1,9}', val) for col,val in filled[1:]), 'AMBIGUOUS_TOTAL')
            footer = True
            continue
        present = {label for k,label in columns.items() if values.get(k)}
        codes = []
        for col, value in filled:
            if columns.get(col) in TRACKING:
                tokens = re.split(r'[\s,;、]+', value)
                require(all(_number(token) for token in tokens), 'AMBIGUOUS_TRACKING')
                codes.extend(token.upper() for token in tokens)
        require(codes or present & ORDER or (present & GOODS and present & QUANTITY),
                'UNCLASSIFIED_ROW')
        budget['rows'] -= 1
        require(budget['rows'] >= 0, 'TABLE_SIZE')
        rows.append((name, number))
        waybills.extend(codes)
    # A workbook may contain unused, completely blank default tabs.
    require((columns is None and not title) or rows, 'EMPTY_TABLE')
    return rows, waybills


def _xlsx(data):
    rows, numbers = [], []
    count = _directory(data)
    with ZipFile(io.BytesIO(data)) as book:
        files = book.infolist()
        require(len(files) == count and len(set(book.namelist())) == len(files)
                and sum(i.file_size for i in files) <= 8*MIB
                and all(i.file_size <= 2*MIB and i.compress_type in (0,8)
                        and not i.flag_bits & 1 for i in files), 'UNSUPPORTED_ZIP')
        require(not any(i.filename.casefold().endswith(('.bin', '.vba')) for i in files),
                'UNSUPPORTED_WORKBOOK')
        parts = {}
        remaining = 8*MIB
        for info in files:
            blob = _expanded(data, book, info, min(2*MIB, remaining))
            remaining -= len(blob)
            if info.filename.endswith(('.xml','.rels')):
                parts[info.filename] = blob
        budget = {'characters': 4*MIB, 'cells': 65536, 'rows': 5000}
        wb = _xml(parts, 'xl/workbook.xml', MAIN+'workbook')
        rels = _xml(parts, 'xl/_rels/workbook.xml.rels', REL+'Relationships')
        links = {}
        for rel in rels.findall(REL+'Relationship'):
            rid = rel.attrib['Id']
            require(rid not in links and rel.get('TargetMode', 'Internal') == 'Internal', 'RELATION')
            links[rid] = (rel.attrib['Type'], rel.attrib['Target'])
        shared = []
        if 'xl/sharedStrings.xml' in book.namelist():
            table = _xml(parts, 'xl/sharedStrings.xml', MAIN+'sst')
            shared = [_text(si) for si in table.findall(MAIN+'si')]
        used = set()
        for node in wb.findall(MAIN+'sheets/'+MAIN+'sheet'):
            require(not _conflict(unicodedata.normalize('NFKC', node.get('name',''))), 'TABLE_CHANGE')
            kind, target = links[node.attrib['{'+OFFICE+'}id']]
            name = target[1:] if target.startswith('/') else 'xl/'+target
            require(kind == OFFICE+'/worksheet' and name not in used
                    and re.fullmatch(r'xl/worksheets/sheet[0-9]+\.xml', name)
                    and node.get('state', 'visible') == 'visible', 'UNSUPPORTED_SHEET')
            used.add(name)
            sheet = _xml(parts, name, MAIN+'worksheet')
            require(not any(col.get('hidden', '0') not in ('0','false')
                            for col in sheet.findall(MAIN+'cols/'+MAIN+'col')), 'HIDDEN_COLUMN')
            items, codes = _table(sheet, name, shared, budget)
            rows.extend(items)
            numbers.extend(codes)
        require(rows, 'TABLE_SIZE')
    return rows, numbers


def _attachment(path):
    """Verify file identity around open. Pin the directory and disallow links where supported."""
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    parent = path.parent.lstat()
    before = path.lstat()
    require(stat.S_ISDIR(parent.st_mode) and stat.S_ISREG(before.st_mode), 'MEDIA_CHECKSUM')
    with ExitStack() as stack:
        if os.open in os.supports_dir_fd and hasattr(os,'O_DIRECTORY'):
            folder = os.open(path.parent, flags | os.O_DIRECTORY)
            stack.callback(os.close,folder)
            require(os.path.samestat(parent,os.fstat(folder)), 'MEDIA_CHECKSUM')
            fd = os.open(path.name,flags,dir_fd=folder)
        else:
            fd = os.open(path, flags | getattr(os,'O_BINARY',0))
        stack.callback(os.close,fd)
        opened = os.fstat(fd)
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(before,opened) and
                os.path.samestat(parent,path.parent.lstat()), 'MEDIA_CHECKSUM')
        with os.fdopen(fd,'rb',closefd=False) as stream:
            data = stream.read(4*MIB+1)
        require(os.path.samestat(opened,path.lstat()) and
                os.path.samestat(parent,path.parent.lstat()), 'MEDIA_CHECKSUM')
        return data


def review(config, snapshot, state, generation, key, version, permits, pseudonym_key):
    """Call from an authorized review host. The keyed tokens are private, not public data."""
    require(callable(permits) and type(pseudonym_key) is bytes and len(pseudonym_key) >= 32,
            'ACCESS_DENIED')

    def project(cfg, root, item):
        def pseudonym(*parts):
            msg = encode(['evidence-v1', cfg['corp'], cfg['scope'], *parts])
            return hmac.new(pseudonym_key, msg, 'sha256').hexdigest()

        rows, tickets, pending = [], [], Counter()
        if item['kind'] == 'text':
            for part in item['fragments']:
                text = part['original']
                if len(text) <= 65536:
                    tickets.extend(_tracking(text))
                else:
                    pending['oversize_text'] += 1
        elif item['kind'] != 'file':
            # No inference from an embedded quotation, photo, PDF or forwarded document.
            pending['manual_review'] += 1
        else:
            for ident, checksum in item['media_sha256'].items():
                require(HEX.fullmatch(ident) and checksum, 'MEDIA_CHECKSUM')
                path = root/'media'/ident
                data = _attachment(path)
                if len(data) > 4*MIB:
                    pending['oversize_file'] += 1
                    continue
                require(hashlib.sha256(data).hexdigest() == checksum, 'MEDIA_CHECKSUM')
                if not data.startswith(b'PK\x03\x04'):
                    pending['manual_review'] += 1
                    continue
                try:
                    positions, codes = _xlsx(data)
                except Exception:
                    # A damaged or unfamiliar document is not an empty shipment.
                    # Never expose untrusted parser errors, sheet names or cell contents.
                    pending['unsupported_table'] += 1
                    continue
                rows.extend(pseudonym('row', key, ident, checksum, sheet, n)
                            for sheet, n in positions)
                tickets.extend(codes)
        if not rows and not tickets and not pending:
            pending['no_explicit_match'] += 1
        unique = sorted({pseudonym('ticket', val) for val in tickets})
        return dict(status='needs_review', row_keys=rows, tracking_keys=unique,
                    row_count=len(rows), tracking_count=len(unique),
                    tracking_occurrences=len(tickets), pending=dict(pending))

    return clean._controlled(config, snapshot, state, generation, key, version, permits, project)


def demo():
    """Fictional tokens only. Never take a workspace path or a secret from the CLI."""
    numbers = _tracking('运单号: 500000000001, 500000000002\n快递单号: 500000000001')
    require(len(numbers) == 3 and len(set(numbers)) == 2, 'DEMO_FAILED')
    return dict(connected=False, tracking_count=len(set(numbers)),
                tracking_occurrences=len(numbers), status='needs_review')


if __name__ == '__main__':
    if sys.argv[1:] != ['demo']:
        sys.exit('Usage: python3 -B scripts/evidence.py demo')
    print(json.dumps(demo(), sort_keys=True))
