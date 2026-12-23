"""One bounded local run. Only 'run' contacts the tenant. 'sdk' can fetch a pinned library."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import tempfile

from archive import Invalid, digest, parse, private_dir, require, save, sync_directory
from bridge import backfill, collect_once
from clean import channel, policy_hash, profile, run as clean
from official import OfficialProvider
from receive import receive
from locks import exclusive
import sdk_bundle
import setup_host as host


@contextmanager
def workspace(home):
    root = Path(home).expanduser().absolute()
    skill = Path(__file__).resolve().parents[1]
    require(not root.is_symlink() and skill != root.resolve() and
            skill not in root.resolve().parents and root.resolve() != skill.parent,
            'DATA_OUTSIDE_SKILL_REQUIRED')
    if (skill.parent/'tools'/'package.py').is_file():
        require(skill.parent not in root.resolve().parents, 'DATA_OUTSIDE_SKILL_REQUIRED')
    private_dir(root)
    with exclusive(root/'.running', 'JOB_BUSY'):
        yield root


def bind(home, cfg, mode, previous_cfg=None):
    pin = home/'.binding'
    full = profile(cfg)
    binding = digest(['policy-v2', mode, policy_hash(cfg)])
    require(not pin.is_symlink(), 'BINDING_PATH')
    if pin.exists():
        saved = parse(host.private_file(pin).read_bytes())
        if saved == binding:
            return
        if saved != digest([mode, full]):
            require(previous_cfg is not None and
                    saved == digest([mode, profile(previous_cfg)]) and
                    policy_hash(previous_cfg) == policy_hash(cfg), 'NEW_WORKSPACE_REQUIRED')
        # Upgrade only after matching a beta.1 pin. Authorization is always
        # checked against the entire new configuration, including signals.
    else:
        require(not any((home/name).exists() for name in ('raw', 'inbox', 'state')),
                'FRESH_WORKSPACE_REQUIRED')
    save(pin, binding)


class ScopedProvider(OfficialProvider):
    def permitted_recall(self, message, known):
        self.recheck()
        return bool(known or self.permitted(message))


def _begin(home):
    marker = home/'.refresh'
    if os.path.lexists(marker):
        require(not marker.is_symlink() and marker.is_file()
                and parse(marker.read_bytes()) == {'refresh_pending': True}, 'BINDING_PATH')
    else:
        save(marker, {'refresh_pending': True})
        sync_directory(home)


def _finish(home, source, result, check):
    check()
    generation = result['cleaning']['generation']
    for root in (source, home/'inbox'):
        require(parse((root/'current.json').read_bytes())['generation'] == generation, 'SOURCE_CHANGED')
    sync_directory(home/'state')
    (home/'.refresh').unlink()
    sync_directory(home)
    return result


def process(home, source, check, waivers=None, decisions=None, previous_cfg=None, *, collecting=False):
    """The same intake and cleaning path runs for live, snapshot and synthetic inputs."""
    config = home/'profile.json'
    check()
    if not collecting:
        _begin(home)
    receipt = receive(config, source, home/'inbox', check=check)
    check()
    report = clean(config, home/'inbox', home/'state', decisions, waivers, check=check,
                   previous_cfg=previous_cfg)
    require(report['generation'] == receipt['generation'], 'GENERATION_CHANGED')
    check()
    result = dict(intake=receipt, cleaning=report, next_steps=list(report['next_steps']))
    return result if collecting else _finish(home, Path(source), result, check)


def cycle(home, provider, check, *, pages=10, media_limit=50, max_bytes=100*1024**2,
          repair=False, waivers=None, decisions=None, first_match=False, previous_cfg=None):
    check()
    _begin(home)
    raw = home/'raw'
    repair_stats = dict(scanned=0, registered=0, issues=0)
    if repair:
        after = 0
        while True:
            batch = backfill(raw, provider, after=after, limit=250)
            for field in repair_stats:
                repair_stats[field] += batch[field]
            if not batch['scanned']:
                break
            after = batch['after']
    count = collect_once(raw, provider, pages=pages, media_limit=media_limit,
                         max_bytes=max_bytes, first_match=first_match)
    result = process(home, raw/'published', check, waivers, decisions, previous_cfg, collecting=True)
    require(result['cleaning']['source_seq'] == count['seq'], 'SOURCE_CHANGED')
    attachments = result['cleaning']['attachments']
    work = result['next_steps']
    if not count['empty_page']:
        work.append('FETCH_MORE_PAGES')
    if count['due']:
        work.append('FETCH_MORE_MEDIA' if media_limit else 'MEDIA_DISABLED')
    if count['deferred']:
        work.append('WAIT_FOR_RETRY')
    if count['failed']:
        work.append('INSPECT_FAILED_MEDIA')
    if attachments['unregistered']:
        work.append('REPAIR_REGISTRATIONS')
    if attachments['parse_issues']:
        work.append('INSPECT_UNKNOWN')
    result.update(collection=count, more_pages=not count['empty_page'], next_steps=work,
                  media_pending=count['pending'] > 0,
                  received_all_registered=(count['pending'] == 0 and count['failed'] == 0))
    if repair:
        result['backfill'] = repair_stats
    return _finish(home, raw/'published', result, check)


def live(home, **options):
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cfg = host.read_config(home)
    approval = host.authorized(home, cfg)
    bind(home, cfg, 'live', options.get('previous_cfg'))

    def check():
        require(host.authorized(home, cfg) == approval, 'AUTHORIZATION_CHANGED')
        return True

    credential = host.secret(home)
    host.entitlement(cfg['corp'], credential, approval['archive_userid'])
    with ScopedProvider(cfg['corp'], cfg['scope'], sdk_major=4,
                        sdk_path=sdk_bundle.verified_sdk(home), key_versions=host.key_map(home),
                        resolve_secret=lambda corp: credential, authorize=lambda *_: check(),
                        permitted=lambda msg: cfg.get('all_api', False) or channel(msg, cfg) is not None
                        ) as provider:
        result = cycle(home, provider, check, first_match=not cfg.get('all_api', False), **options)
    result.update(mode='live', connected=True, decrypted_this_run=result['collection']['received'] > 0)
    return result


def local(home, snapshot, **options):
    cfg = host.read_config(home)
    record = host.authorized(home, cfg, False)
    bind(home, cfg, 'snapshot', options.get('previous_cfg'))

    def check():
        require(host.authorized(home, cfg, False) == record, 'AUTHORIZATION_CHANGED')

    return dict(mode='snapshot', connected=False, **process(home, snapshot, check, **options))


def trial():
    from demo import Fictional, event, profile as example
    with tempfile.TemporaryDirectory() as scratch:
        with workspace(Path(scratch)/'sample') as home:
            host.initialize(home)
            cfg = example()
            save(home/'profile.json', cfg)
            bind(home, cfg, 'demo')
            part = dict(type='ChatRecordImage', content=json.dumps({'sdkfileid':'demo-image'}))
            provider = Fictional([event(1), event(2, kind='chatrecord', value={'item':[part, part]}),
                                  event(3, room='outside')])
            def check():
                require(host.read_config(home) == cfg, 'DEMO_PROFILE_CHANGED')

            first = cycle(home, provider, check, media_limit=0, first_match=True)
            late = cycle(home, provider, check)
            provider.events.append(event(4, kind='revoke', value={'pre_msgid':'msg-1'}, room=''))
            recall = cycle(home, provider, check)
            replay = cycle(home, provider, check)
            require(first['cleaning']['attachments']['missing'] == 2 and
                    late['collection']['completed'] == 1 and late['cleaning']['attachments']['received'] == 2
                    and recall['cleaning']['statuses'].get('withdrawn') == 1
                    and replay['cleaning']['changes'] == {}, 'DEMO_FAILED')
            # A second, unrelated home follows the documented offline setup with a synthetic approval.
            with workspace(Path(scratch)/'receiver') as receiver:
                host.initialize(receiver)
                save(receiver/'profile.json', cfg)
                require(not host.doctor(receiver, False)['ready'], 'DEMO_APPROVAL_BYPASS')
                save(receiver/'approval.json', dict(approved_profile=profile(cfg),
                                                    archive_userid='', all_api_authorized=False))
                require(host.doctor(receiver, False)['ready'], 'DEMO_RECEIVER')
                source = home/'raw'/'published'
                arrived = local(receiver, source)
                repeated = local(receiver, source)
                require(arrived['cleaning']['changes'] == {'new': 3}
                        and repeated['cleaning']['changes'] == {}
                        and repeated['intake']['copied'] == 0, 'DEMO_SYNC')
            return dict(mode='synthetic', connected=False, initial=first['cleaning']['statuses'],
                        independent_receiver=dict(new=arrived['cleaning']['changes']['new'],
                                                  replay_copied=repeated['intake']['copied'],
                                                  replay_changes=repeated['cleaning']['changes']),
                        excluded=first['collection']['excluded'],
                        late_at_same_seq=late['cleaning']['attachments'],
                        after_recall=recall['cleaning']['statuses'], replay=replay['cleaning']['changes'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('demo')
    for name in ('init', 'doctor', 'sdk', 'keygen', 'run', 'sync'):
        cmd = sub.add_parser(name)
        cmd.add_argument('--home', required=True, type=Path)
        if name == 'sdk':
            cmd.add_argument('--bundle', type=Path)
        if name == 'keygen':
            cmd.add_argument('--version', required=True, type=int)
        if name == 'doctor':
            cmd.add_argument('--offline', action='store_true')
        if name == 'sync':
            cmd.add_argument('--snapshot', required=True, type=Path)
        if name in ('run', 'sync'):
            cmd.add_argument('--previous-profile', type=Path)
            cmd.add_argument('--waivers', type=Path)
            cmd.add_argument('--decisions', type=Path)
        if name == 'run':
            cmd.add_argument('--repair', action='store_true')
            cmd.add_argument('--pages', type=int, default=10)
            cmd.add_argument('--media-limit', type=int, default=50)
            cmd.add_argument('--max-bytes', type=int, default=100*1024**2)
    args = vars(parser.parse_args(argv))
    name = args.pop('command')
    try:
        if name == 'demo':
            result = trial()
        else:
            with workspace(args.pop('home')) as home:
                if name == 'init':
                    result = host.initialize(home)
                elif name == 'sdk':
                    sdk_bundle.install(home, **args)
                    result = dict(sdk_verified=True, connected=False)
                elif name == 'keygen':
                    result = host.generate_key(home, **args)
                else:
                    status = host.doctor(home, name != 'sync' and not args.get('offline'))
                    if name == 'doctor' or not status['ready']:
                        print(json.dumps(status, sort_keys=True, ensure_ascii=False))
                        return 0 if status['ready'] else 2
                    prior = args.pop('previous_profile')
                    if prior is not None:
                        args['previous_cfg'] = parse(host.private_file(prior).read_bytes())
                    result = (live if name == 'run' else local)(home, **args)
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc, Invalid) else type(exc).__name__
        hints = {
            'FIRST_MATCH_REQUIRED': '首次采集没有匹配到已授权会话。请核对群 ID、私聊成员 ID 和测试消息，未提交本次游标。',
            'FIRST_MATCH_BUDGET': '本轮页数已用尽，尚未匹配到获准会话。核对范围后可提高 --pages 重试，未提交本次游标。',
            'NEW_WORKSPACE_REQUIRED': '范围或模式变更需新目录和审批。仅修改关键词且从 beta.1 直接迁移时，可用 --previous-profile 提供原配置核验。',
            'PROFILE_CHANGED': '请核对范围与旧配置。仅修改关键词且从 beta.1 直接迁移时，用 --previous-profile 提供旧配置。',
            'JOB_BUSY': '先确认是否另有任务运行。旧锁或异常文件须由运维核验，不要删除 .lock 文件。',
            'CACHE_BUSY': '收件锁不可用。请核对是否有并发作业或旧版遗留目录，不要删除 .lock 文件。',
            'STATE_BUSY': '清洗锁不可用。请核对是否有并发作业或旧版遗留目录，不要删除 .lock 文件。',
            'OUTSIDE_PARTITION': '交付快照含未批准的会话。请在源端按正确范围重新导出。',
            'MISSING_KEY_VERSION': '请管理员在本机补齐消息所用版本的私钥，不要发送密钥原文。',
            'MESSAGE_CONFLICT': '同一消息标识对应内容不一致。本页已停止，请在本机核对来源。',
        }
        failure = dict(blocked=code, current_result=False)
        if code in hints:
            failure['action'] = hints[code]
        print(json.dumps(failure, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == '__main__':
    os.umask(0o077)
    sys.exit(main())
