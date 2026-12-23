"""Advisory links to direct keyword hits, recomputed from one complete snapshot."""
from collections import defaultdict
import re
import unicodedata

from archive import MEDIA, digest, number, token

ACK = re.compile(r'(?:嗯[嗯呐]?|是的|对的?|收到|好[的滴呀]?|可以|行[的呢]?|明白|没问题|ok|1)[。!~]*')


def _channel(message):
    # The caller has already checked tenant, scope and visibility. Use tuples,
    # not joined strings, so IDs containing delimiters cannot merge two chats.
    room = message.get('roomid', '')
    if room != '':
        return ('room', room) if token(room) else None
    sender, recipients = message.get('from'), message.get('tolist')
    if (token(sender) and isinstance(recipients, list) and len(recipients) == 1
            and token(recipients[0]) and sender != recipients[0]):
        return ('pair', *sorted((sender, recipients[0])))
    return None


def _window(message, row):
    kind = message.get('msgtype')
    if kind in MEDIA and row['status'] in ('read_media', 'waiting_media'):
        return 30 * 60 * 1000
    if kind == 'text' and row['status'] == 'candidate' and not row.get('signals'):
        text = message['text']['content']
        if ACK.fullmatch(unicodedata.normalize('NFKC', text).strip().casefold()):
            return 5 * 60 * 1000
    return 0


def build(cfg, messages, rows):
    """Map target keys to ordered, non-transitive hints. Never persist chat IDs or text."""
    if not cfg.get('signals'):
        return {}
    groups = defaultdict(list)
    corp = cfg['corp']
    for mid, (seq, message) in messages.items():
        channel = _channel(message)
        if channel is None or any(message.get(k, corp) != corp for k in ('corp', 'corpid', 'corp_id')):
            continue
        key = digest([corp, mid])
        row = rows[key]
        tags, window = [], 0
        stamp = message.get('msgtime', 0)
        if number(stamp) and stamp > 0:
            if message.get('msgtype') == 'text' and row['status'] == 'candidate':
                tags = sorted(set(row.get('signals', ())).intersection(cfg['signals']))
            window = _window(message, row)
        # Hidden items still occupy their real positions. Do not close up gaps
        # when only a few messages are being reviewed or media arrive late.
        groups[channel].append((seq, key, stamp, tags, window))

    links = {}
    for group in groups.values():
        group.sort()
        for i, (_, key, stamp, _, window) in enumerate(group):
            if not window:
                continue
            neighbours = group[max(0, i-3):i] + group[i+1:i+4]
            sources = [dict(key=other, signals=tags) for _, other, when, tags, _ in neighbours
                       if tags and abs(when - stamp) <= window]
            if not sources:
                continue
            if rows[key]['status'] == 'candidate':
                domains = {label for source in sources for label in source['signals']}
                if len(domains) != 1:
                    continue
            links[key] = sources
    return links
