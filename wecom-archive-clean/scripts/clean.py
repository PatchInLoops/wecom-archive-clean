"""Local review queue. No message text, names or filenames are written to the queue."""
import argparse
import json
import os
from contextlib import ExitStack

import context_signals
import re
import sys
import unicodedata
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from locks import exclusive
from archive import (Invalid, digest, is_recall, recall_target, media_id, parse, parts_for, private_dir, read_snapshot,
                     require, save, token)


def profile(cfg):
    require(set(cfg) <= {'corp','scope','rooms','direct_pairs','restrict','signals','legacy','all_api'}
            and token(cfg['corp']) and token(cfg['scope']) and type(cfg.get('legacy',False)) is bool, 'PROFILE')
    for field in ['rooms','direct_pairs','restrict']:
        require(isinstance(cfg.get(field,[]), list), 'PROFILE_LIST')
    require(all(token(t) for t in cfg.get('rooms',[])+cfg.get('restrict',[])), 'PROFILE_IDS')
    for pair in cfg.get('direct_pairs',[]):
        require(isinstance(pair,list) and len(pair) == 2 and all(map(token,pair))
                and pair[0] != pair[1], 'DIRECT_PAIR')
    selected = bool(cfg.get('rooms') or cfg.get('direct_pairs'))
    require(type(cfg.get('all_api', False)) is bool and selected != cfg.get('all_api', False), 'EMPTY_SCOPE')
    require('*' not in cfg.get('rooms', []) and
            all('*' not in pair for pair in cfg.get('direct_pairs', [])), 'WILDCARD')
    for tag, phrases in cfg.get('signals',{}).items():
        require(re.fullmatch('[a-z][a-z0-9_]{0,39}',tag) and isinstance(phrases,list)
                and phrases and all(map(token,phrases)), 'SIGNAL_RULE')
    return digest(cfg)


def policy_hash(cfg):
    """Include every configuration field except advisory keyword rules."""
    return digest({k: v for k, v in cfg.items() if k != 'signals'})


def channel(m, cfg):
    room = m.get('roomid')
    if room:
        return ['room', room] if cfg.get('all_api') or room in cfg.get('rooms',[]) else None
    sender, recipients = m.get('from'), m.get('tolist')
    if token(sender) and isinstance(recipients,list) and len(recipients)==1 and token(recipients[0]):
        pair = sorted([sender,recipients[0]])
        if cfg.get('all_api') or any(sorted(p)==pair for p in cfg.get('direct_pairs',[])):
            return ['pair',pair]
    return None


def normal(text):
    return ' '.join(unicodedata.normalize('NFKC', text).casefold().split())


def recall_index(messages):
    """Match original IDs first. Contradictory metadata never unseals an original."""
    withdrawn, pending, orphan = set(), set(), set()
    conflicts = {}
    for mid, (_, msg) in messages.items():
        if not is_recall(msg):
            continue
        target = recall_target(msg)
        if target is None:
            conflicts[mid] = 'RECALL_TARGET'
            continue
        if target not in messages:
            conflicts[mid] = 'RECALL_ORPHAN'
            orphan.add(target)
            continue
        original = messages[target][1]
        room, sender = msg.get('roomid'), msg.get('from')
        reason = None
        if msg.get('msgtype') != 'revoke':
            reason = 'RECALL_SCHEMA'
        elif is_recall(original):
            reason = 'RECALL_CHAIN'
        elif room and room != original.get('roomid'):
            reason = 'RECALL_ROOM'
        elif not token(sender) or sender != original.get('from'):
            reason = 'RECALL_SENDER'
        elif not original.get('roomid') and msg.get('tolist') != original.get('tolist'):
            reason = 'RECALL_RECIPIENT'
        if reason:
            conflicts[mid] = reason
            pending.add(target)
        else:
            # A matching sender and ID can identify a group recall without roomid.
            withdrawn.add(target)
    return withdrawn, pending - withdrawn, conflicts, len(orphan)


def _hits(cfg, fragments):
    texts = [normal(t) for t in fragments]
    return sorted({(tag, word) for tag, terms in cfg.get('signals', {}).items()
                   for word in map(normal, terms) if word and any(word in text for text in texts)})


def classify(cfg, mid, m, media, recalls, hit_digests=None):
    withdrawn, pending, conflicts, _ = recalls
    if mid in conflicts:
        details = dict(reason=conflicts[mid])
        target = recall_target(m)
        if target is not None:
            details['target_key'] = digest([cfg['corp'],target])
        return 'recall_conflict', details
    if is_recall(m):
        return 'recall', {}
    if mid in withdrawn:
        return 'withdrawn', {}
    conv = channel(m,cfg)
    if not conv and not cfg.get('all_api'):
        return 'out_of_scope', {}
    if (not conv or mid in cfg.get('restrict',[]) or m.get('restricted',False) is not False
            or m.get('action','send') != 'send'):
        return 'restricted', {}
    parts = parts_for(m)
    refs = [[item['_path'], item['_type'], media_id(cfg['corp'], mid, item['sdkfileid'])]
            for item in parts['media']]
    detail = {'refs': refs, 'issues': parts['issues']}
    if mid in pending:
        # Keep missing/waived accounting, but no text, labels or review access.
        return 'recall_pending', detail
    if not refs and not parts['fragments'] and not parts['issues']:
        detail['issues'].append('EMPTY_CONTENT')
    if parts['issues'] or not m.get('msgtime') or not token(m.get('from')):
        return 'unknown', detail
    if any(not media.get(ident) for _, _, ident in refs):
        return 'waiting_media', detail
    if refs:
        return 'read_media', dict(attachments=len(media), **detail)
    hits = _hits(cfg, parts['fragments'])
    tags = sorted({tag for tag,_ in hits})
    if hits and hit_digests is not None:
        key = digest([cfg['corp'], mid])
        hit_digests[key] = digest([key, hits])
    return 'candidate', dict(thread=digest([cfg['corp'],conv]), signals=tags)


def _version(binding, key, record, revision):
    evidence = [binding, key, record['seq'], record['body_hash'], record['media'], record['status']]
    # Preserve existing beta.2 versions for unaffected rows only.
    if revision:
        # A -> B -> A on an unchanged snapshot must not revive decisions from A.
        evidence.append(revision)
    if record.get('context_signals'):
        evidence.append(record['context_signals'])
    return digest(evidence)


def transform(cfg, snapshot, previous, now, previous_cfg=None):
    binding = profile(cfg)
    policy = policy_hash(cfg)
    relabel = bool(previous and previous['profile'] != binding)
    if relabel:
        # A beta.1 queue has no separate policy digest. Require the actual old
        # profile, verified against its full hash, before comparing scopes.
        old_policy = previous.get('policy')
        if previous_cfg is not None:
            require(profile(previous_cfg) == previous['profile'], 'PROFILE_CHANGED')
            old_policy = policy_hash(previous_cfg)
        require(old_policy == policy, 'PROFILE_CHANGED')
    gen, cursor, messages, media = read_snapshot(snapshot, cfg['corp'], cfg['scope'], cfg.get('legacy',False))
    require(cursor >= previous.get('source_seq',0), 'CURSOR_REGRESSION')
    prior_revision = previous.get('rules_revision', 0)
    revision = prior_revision + int(relabel)
    old = previous.get('records',{})
    recalls = recall_index(messages)
    matches = sum(1 for _, m in messages.values() if not is_recall(m)
                  and (cfg.get('all_api') or channel(m, cfg)))
    if messages and not matches and not cfg.get('all_api'):
        # A standalone, in-scope recall may legitimately arrive before its target.
        require(all(is_recall(m) for _, m in messages.values())
                and any(channel(m, cfg) for _, m in messages.values()), 'OUTSIDE_PARTITION')
    rows, changes = {}, Counter()
    hit_digests, prior_hits = {}, dict(previous.get('hit_digests', {}))
    if relabel:
        changes['signals_updated'] = 1
    for mid,(seq,m) in messages.items():
        key = digest([cfg['corp'],mid])
        before = old.get(key)
        body = digest(m)
        if before:
            require(before['seq'] == seq and before['body_hash'] == body, 'MESSAGE_CONFLICT')
            for ident,sha in before['media'].items():
                require(ident in media[mid] and (sha is None or sha == media[mid][ident]), 'MEDIA_REGRESSION')
        status, extra = classify(cfg,mid,m,media[mid],recalls,hit_digests)
        if (relabel and before and 'hit_digests' not in previous and previous_cfg is not None
                and before.get('signals') and status == 'candidate'):
            # An old queue stored only category names. Rebuild solely from a
            # verified prior profile and a still-visible unchanged original.
            prior_hits[key] = digest([key, _hits(previous_cfg, parts_for(m)['fragments'])])
        rows[key] = dict(seq=seq, time_ms=m.get('msgtime',0),
                         first_seen=before['first_seen'] if before else now,
                         body_hash=body, media=media[mid], status=status, **extra)
    require(old.keys() <= rows.keys(), 'SOURCE_SHRANK')
    # Establish visibility for the whole generation before looking at neighbours.
    links = context_signals.build(cfg, messages, rows)
    changed_hits = {k for k in hit_digests if relabel and prior_hits.get(k) != hit_digests[k]}
    for key,record in rows.items():
        if key in links:
            record['context_signals'] = links[key]
        record['version'] = _version(binding, key, record, revision)
        before = old.get(key)
        status = record['status']
        same_evidence = (before and before['status'] == status and before['media'] == record['media']
                         and before['version'] == _version(previous['profile'], key, before, prior_revision))
        same_labels = (before and before.get('signals') == record.get('signals')
                       and before.get('context_signals') == record.get('context_signals')
                       and key not in changed_hits
                       and not any(link['key'] in changed_hits for link in links.get(key, ())))
        if same_evidence and same_labels:
            for field in ('review', 'held_review'):
                if field in before:
                    record[field] = before[field]
            if relabel and 'review' in record:
                changes['review_retained'] += 1
        else:
            changes['new' if not before else 'changed'] += 1
            if before and ('review' in before or 'held_review' in before) and (
                    status == 'recall_pending' or (same_evidence and not same_labels)):
                record['held_review'] = before.get('review', before.get('held_review'))
                if 'review' in before:
                    changes['review_held'] += 1
            elif before and ('review' in before or 'held_review' in before):
                changes['review_invalidated'] += 1
    return dict(profile=binding,policy=policy,rules_revision=revision,generation=gen,source_seq=cursor,
                scope_matches=matches, orphan_recalls=recalls[3], records=rows,
                hit_digests=hit_digests), changes


def review(doc, decisions):
    require(set(decisions)=={'generation','items'} and decisions['generation']==doc['generation']
            and isinstance(decisions['items'],list) and decisions['items'], 'STALE_REVIEW')
    seen=set()
    for item in decisions['items']:
        require(set(item)=={'key','version','decision'} and item['key'] not in seen, 'REVIEW_FIELDS')
        seen.add(item['key'])
        row = doc['records'].get(item['key'])
        require(row and row['version']==item['version'] and row['status'] in ('candidate','read_media'),
                'NOT_REVIEWABLE')
        require(item['decision'] in ('follow_up','needs_proof','reference','irrelevant'), 'DECISION')
        row['review'] = item['decision']
        row.pop('held_review', None)


def attachment_report(doc, waivers):
    """Count appearances separately from files. Exemptions never alter receipt or review."""
    require(isinstance(waivers, dict) and set(waivers) == {'profile','waived'}
            and waivers['profile'] == doc['profile'] and isinstance(waivers['waived'], list),
            'WAIVER_PROFILE')
    approved = set()
    for ref in waivers['waived']:
        require(isinstance(ref, list) and len(ref) == 4 and type(ref[0]) is int and
                all(token(x) for x in ref[1:]) and tuple(ref) not in approved, 'WAIVER_FORMAT')
        approved.add(tuple(ref))
    known, active, ids, hashes = set(), set(), set(), set()
    missing = waived = unregistered = issues = 0
    for row in doc['records'].values():
        issues += len(row.get('issues', []))
        for path, kind, ident in row.get('refs', []):
            ref = (row['seq'], path, kind, ident)
            known.add(ref)
            ids.add(ident)
            if row['media'].get(ident):
                hashes.add(row['media'][ident])
                continue
            missing += 1
            unregistered += ident not in row['media']
            if ref in approved:
                waived += 1
                active.add(ref)
    # A later recall may remove a previously approved occurrence from the active set.
    require(approved <= known | {tuple(r) for r in doc.get('waived', [])}, 'WAIVER_NOT_FOUND')
    doc['waived'] = [list(ref) for ref in sorted(active)]
    return dict(occurrences=len(known), received=len(known)-missing, missing=missing,
                waived=waived, actionable=missing-waived, unregistered=unregistered,
                distinct_ids=len(ids), distinct_sha256=len(hashes), parse_issues=issues)


def receipt(doc,changes):
    records=sorted(doc['records'].values(),key=lambda r:r['seq'])
    through=None
    for r in records:
        if 'review' not in r and r['status'] not in {'recall','withdrawn','restricted','out_of_scope'}:
            break
        through=r['seq']
    scope = 'matched' if doc['scope_matches'] else ('recalls_only' if records else 'empty')
    statuses = dict(Counter(r['status'] for r in records))
    held = dict(Counter(r['held_review'] for r in records if 'held_review' in r))
    todo = []
    if scope != 'matched':
        todo.append('VERIFY_SCOPE')
    if statuses.get('recall_conflict'):
        todo.append('VERIFY_RECALL')
    if held:
        todo.append('RECHECK_HELD_REVIEWS')
    return dict(generation=doc['generation'], source_seq=doc['source_seq'],
                scope_status=scope, scope_matches=doc['scope_matches'], next_steps=todo,
                queue_max_seq=records[-1]['seq'] if records else None,
                reviewed_or_excluded_through=through, indexed_through=None,
                orphan_recalls=doc['orphan_recalls'], changes=dict(changes),
                statuses=statuses, held_reviews=held,
                reviewed=dict(Counter(r['review'] for r in records if 'review' in r)),
                unreviewed=sum('review' not in r and r['status'] in (
                               'candidate','read_media','unknown','waiting_media','recall_pending','recall_conflict')
                               for r in records))


def load_state(path):
    require(not path.is_symlink(), 'STATE_PATH')
    if not path.exists():
        return {}
    saved=parse(path.read_bytes())
    require(saved.pop('checksum')==digest(saved) and saved['schema']==1, 'STATE_CORRUPT')
    return saved['queue']


def _guard(stack, config, snapshot, state, *, reading, managed=False):
    # A managed queue always belongs to its local inbox, even after a failed
    # refresh. Never substitute an older retained source with a matching generation.
    home = state.parent
    if any(os.path.lexists(root/'.binding') for root in (config.parent, home)):
        require(config == home/'profile.json' and state == home/'state' and snapshot == home/'inbox'
                and not home.is_symlink() and not snapshot.is_symlink(), 'STALE_REVIEW')
        if reading or not managed:
            stack.enter_context(exclusive(home/'.running', 'JOB_BUSY', reader=True))
            require(not os.path.lexists(home/'.refresh'), 'STALE_REVIEW')
    if os.path.lexists(snapshot/'.binding'):
        stack.enter_context(exclusive(snapshot/'.receiving', 'CACHE_BUSY', reader=True))
    return digest([str(snapshot.resolve()), str(state.resolve())])


def read_for_review(config, snapshot, state, generation, key, version, permits):
    """Enterprise-side single-record view. No logging, transport, or file output."""
    return _controlled(config, snapshot, state, generation, key, version, permits)


def _controlled(config, snapshot, state, generation, key, version, permits, project=None):
    """Keep optional evidence extraction inside the original review lock and gates."""
    config, snapshot, state = (Path(p).absolute() for p in (config,snapshot,state))
    require(not state.is_symlink(), 'STATE_BUSY')
    with exclusive(state/'.writing', 'STATE_BUSY', reader=True), ExitStack() as locks:
        anchor = _guard(locks, config, snapshot, state, reading=True)
        cfg=parse(config.read_bytes())
        binding=profile(cfg)
        require(permits(cfg['corp'],cfg['scope'],generation,key) is True, 'ACCESS_DENIED')
        result = _read_locked(cfg, binding, snapshot, state, generation, key, version, anchor)
        if project is not None:
            result = project(cfg, snapshot, result)
            require(permits(cfg['corp'],cfg['scope'],generation,key) is True, 'ACCESS_DENIED')
        require(profile(parse(config.read_bytes())) == binding and
                parse((snapshot/'current.json').read_bytes())['generation'] == generation, 'STALE_REVIEW')
        return result


def _read_locked(cfg, binding, snapshot, state, generation, key, version, anchor):
    doc=load_state(state/'queue.json')
    require(doc and doc.get('source_anchor')==anchor and doc['profile']==binding and doc['generation']==generation, 'STALE_REVIEW')
    record=doc['records'].get(key)
    require(record and record['version']==version and record['status'] in ('candidate','read_media'),
            'NOT_REVIEWABLE')
    gen,_,messages,media=read_snapshot(snapshot,cfg['corp'],cfg['scope'],cfg.get('legacy',False))
    require(gen==generation, 'STALE_REVIEW')
    recalls=recall_index(messages)
    rows = {}
    for mid,(seq,m) in messages.items():
        status,fields=classify(cfg,mid,m,media[mid],recalls)
        rows[digest([cfg['corp'],mid])] = dict(seq=seq, body_hash=digest(m),
                                               media=media[mid], status=status, **fields)
    links = context_signals.build(cfg, messages, rows)
    for mid,(seq,m) in messages.items():
        if digest([cfg['corp'],mid])!=key:
            continue
        current = rows[key]
        if key in links:
            current['context_signals'] = links[key]
        require(current['status'] in ('candidate','read_media') and
                _version(binding,key,current,doc['rules_revision'])==version, 'NOT_REVIEWABLE')
        texts=parts_for(m)['fragments']
        return dict(seq=seq, generation=gen, time_ms=m['msgtime'], kind=m['msgtype'],
                    fragments=[dict(original=t,normalized=normal(t)) for t in texts],
                    media_sha256=media[mid])
    raise Invalid('MESSAGE_NOT_FOUND')


def run(config, snapshot, state, decisions=None, waivers=None, check=None, previous_cfg=None):
    config, snapshot, state = (Path(p).absolute() for p in (config,snapshot,state))
    left,right=snapshot.resolve(),state.resolve()
    require(left!=right and left not in right.parents and right not in left.parents, 'SEPARATE_ROOTS')
    cfg = parse(config.read_bytes())
    profile(cfg)
    private_dir(state)
    with exclusive(state/'.writing', 'STATE_BUSY'), ExitStack() as locks:
        anchor = _guard(locks, config, snapshot, state, reading=False, managed=check is not None)
        path=state/'queue.json'
        previous=load_state(path)
        require(previous.get('source_anchor', anchor) == anchor, 'STALE_REVIEW')
        now=datetime.now(timezone.utc).isoformat()
        doc,changes=transform(cfg,snapshot,previous,now,previous_cfg)
        doc['source_anchor'] = anchor
        if decisions is not None:
            review(doc,parse(Path(decisions).read_bytes()))
        report=receipt(doc,changes)
        doc['waived'] = previous.get('waived', [])
        exemption = (parse(Path(waivers).read_bytes()) if waivers is not None
                     else dict(profile=doc['profile'], waived=doc['waived']))
        report['attachments'] = attachment_report(doc, exemption)
        output=dict(schema=1,checked_at=now,queue=doc,receipt=report)
        output['checksum']=digest(output)
        if check:
            check()
        require(parse((snapshot/'current.json').read_bytes())['generation']==doc['generation']
                and profile(parse(config.read_bytes())) == doc['profile'], 'SNAPSHOT_CHANGED')
        save(path,output)
        require(parse(path.read_bytes())==output, 'STATE_READBACK')
        return report


def main():
    parser=argparse.ArgumentParser(description='Check an authorized, local archive snapshot.')
    for k in ['config','snapshot','state']:
        parser.add_argument('--'+k,required=True)
    parser.add_argument('--decisions')
    parser.add_argument('--waivers')
    parser.add_argument('--previous-profile',type=Path)
    args=parser.parse_args()
    try:
        options=vars(args)
        prior=options.pop('previous_profile')
        if prior is not None:
            require(not prior.is_symlink() and prior.is_file(), 'PREVIOUS_PROFILE')
            options['previous_cfg']=parse(prior.read_bytes())
        result=run(**options)
        print(json.dumps(result,sort_keys=True))
        return 0
    except Exception as exc:
        code=str(exc) if isinstance(exc,Invalid) else type(exc).__name__
        report=dict(blocked=code, current_result=False)
        if code == 'OUTSIDE_PARTITION':
            report['action']='非空快照未匹配目标会话，请核对获准群 ID 或私聊双方和源端分区。不要扩大授权范围。'
        elif code == 'PROFILE_CHANGED':
            report['action']='核对配置变更。仅修改关键词且从旧版升级时，可用 --previous-profile 提供原配置。'
        print(json.dumps(report,ensure_ascii=False),file=sys.stderr)
        return 2


if __name__=='__main__':
    sys.exit(main())
