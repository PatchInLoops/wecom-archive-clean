"""Local onboarding. No secrets in arguments, logs, CLI output or the Skill tree."""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

from archive import Invalid, parse, private_dir, require, save, token
from clean import profile

OPENSSL = '/usr/bin/openssl'


def initialize(home):
    private_dir(home)
    private_dir(home/'keys')
    templates = {
        'profile.json': dict(corp='', scope='', rooms=[], direct_pairs=[], restrict=[],
                             signals={}, all_api=False),
        'approval.json': dict(approved_profile='', archive_userid='', all_api_authorized=False,
                              page_decryption_authorized=False),
    }
    for name, doc in templates.items():
        path = home/name
        require(not path.is_symlink(), 'UNSAFE_DESTINATION')
        if not path.exists():
            save(path, doc)
    return dict(initialized=True, connected=False)


def private_file(path):
    require(not path.is_symlink() and path.is_file(), 'PRIVATE_FILE_REQUIRED')
    st = path.stat()
    if os.name == 'posix':
        require(st.st_uid == os.getuid() and not st.st_mode & 0o077 and st.st_nlink == 1,
                'PRIVATE_FILE_PERMISSIONS')
    return path


def read_config(home):
    cfg = parse(private_file(home/'profile.json').read_bytes())
    profile(cfg)
    require(not cfg.get('legacy'), 'BOUND_PROFILE_REQUIRED')
    return cfg


def _page_approval_ok(record, live):
    page = record.get('page_decryption_authorized', False)
    return type(page) is bool and (not live or page)


def authorized(home, cfg, live=True):
    record = parse(private_file(home/'approval.json').read_bytes())
    fields = {'approved_profile', 'archive_userid', 'all_api_authorized'}
    # Previously approved snapshots need no host decryption. Never infer live consent.
    require(isinstance(record, dict) and set(record) in (fields, fields | {'page_decryption_authorized'})
            and record['approved_profile'] == profile(cfg)
            and read_config(home) == cfg, 'PROFILE_APPROVAL_REQUIRED')
    require(record['all_api_authorized'] is cfg.get('all_api', False), 'ALL_API_APPROVAL')
    require(_page_approval_ok(record, live), 'PAGE_DECRYPTION_APPROVAL')
    if live:
        require(token(record['archive_userid']), 'ARCHIVE_MEMBER_REQUIRED')
    return record


def generate_key(home, version):
    require(type(version) is int and 0 < version < 2**32, 'KEY_VERSION')
    keys = home/'keys'
    private_dir(keys)
    path = keys/(str(version) + '.pem')
    public = keys/(str(version) + '.pub')
    require(not any(p.is_symlink() or p.exists() for p in (path, public)), 'KEY_EXISTS')
    # Stage both outputs before creating either final name. Never replace an old key.
    with tempfile.TemporaryDirectory(dir=keys) as tmp:
        staged = Path(tmp)/'key'
        pub = Path(tmp)/'public'
        for target, args in [(staged, ['genrsa', '2048']),
                             (pub, ['rsa', '-in', str(staged), '-pubout'])]:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                ret = subprocess.run([OPENSSL] + args, stdin=subprocess.DEVNULL, stdout=stream,
                                     stderr=subprocess.DEVNULL, env={}, timeout=45)
            require(ret.returncode == 0 and target.stat().st_size, 'KEY_GENERATION')
        os.link(staged, path)
        try:
            os.link(pub, public)
        except Exception:
            if path.samefile(staged):
                path.unlink()
            raise
    return dict(created=True, version=version, public_file='keys/' + public.name)


def key_map(home):
    private_dir(home/'keys')
    keys = {}
    for path in (home/'keys').glob('*.pem'):
        require(re.fullmatch(r'[1-9][0-9]{0,9}', path.stem) and int(path.stem) < 2**32,
                'KEY_VERSION')
        keys[int(path.stem)] = private_file(path)
    require(keys, 'MISSING_KEYS')
    return keys


def secret(home):
    path = private_file(home/'archive.secret')
    require(path.stat().st_size <= 4096, 'ARCHIVE_SECRET')
    s = path.read_text(encoding='utf-8').strip()
    require(token(s) and not any(c.isspace() for c in s), 'ARCHIVE_SECRET')
    return s


_SECRET_GUIDANCE = '由管理员在私有工作区安全写入 archive.secret，仅限当前账户读取，勿发到聊天。'

_ACTIONS = {
    'PROFILE': '按接入说明补齐 profile.json，核对字段名及类型。',
    'PROFILE_OR_APPROVAL': '检查配置和审批文件是否为有效 JSON。新工作区先运行 init。',
    'CORP_REQUIRED': '由管理员提供企业 ID，填入 corp。',
    'SCOPE_REQUIRED': '为本次批准范围填写唯一的 scope，收件时要与发端一致。',
    'EMPTY_SCOPE': '限定群聊请填真实 roomid，私聊请填双方 ID。全量授权不能与这两项混用。',
    'PROFILE_LIST': '将 rooms、direct_pairs、restrict 填为列表。',
    'PROFILE_IDS': '核对群 ID 和限制消息 ID，去掉空值。',
    'DIRECT_PAIR': '每个私聊范围要写两个不同的人员 ID。',
    'SIGNAL_RULE': '核对 signals 的类别码及提示词列表。',
    'WILDCARD': '逐一指定授权会话，不使用通配符。',
    'BOUND_PROFILE_REQUIRED': '标准接入只接受明确绑定企业和范围的快照，请先完成旧档映射。',
    'PROFILE_APPROVAL_REQUIRED': '配置完整后由管理员核准范围，将 profile_sha256 填入 approval.json 的 approved_profile。',
    'PAGE_DECRYPTION_APPROVAL': '直连须由管理员核实本机整页解密授权，再在 approval.json 确认 page_decryption_authorized 为布尔 true。'
                                '未获准请改接隔离快照。离线仅需保留默认 false 或旧版缺省值。',
    'ALL_API_APPROVAL': '核对 all_api 与 all_api_authorized。未经单独全量授权，两项均应关闭。',
    'ARCHIVE_MEMBER_REQUIRED': '请管理员在 approval.json 的 archive_userid 填已开通存档的成员 UserID。',
    'PRIVATE_FILE_REQUIRED': '请检查配置和审批文件，使用本地普通文件。',
    'PRIVATE_FILE_PERMISSIONS': '配置和审批文件应属于当前账户，仅本人可读写，不用链接。',
    'LINUX_HOST_REQUIRED': '在获准的 Linux 主机直连，已有授权快照可改用离线收件。',
    'OPENSSL_REQUIRED': '请管理员检查系统 OpenSSL 是否可执行。',
    'SDK_REQUIRED': '核对 Linux 架构，用 sdk 安装本包匹配的官方 v4 原包，勿跳过摘要校验。',
    'ARCHIVE_SECRET': _SECRET_GUIDANCE,
    'PRIVATE_KEYS': '由管理员在 keys 放置对应版本的 RSA 私钥，文件名为版本号加 .pem，权限仅限本人。',
}
_DETAILS = {
    'SDK_REQUIRED': ('SDK_UNSUPPORTED_HOST', 'SDK_NOT_INSTALLED', 'SDK_LIBRARY_PATH',
                     'SDK_LIBRARY_HASH', 'SDK_READ', 'PRIVATE_DIRECTORY_REQUIRED', 'UNSAFE_DIRECTORY'),
    'ARCHIVE_SECRET': ('PRIVATE_FILE_REQUIRED', 'PRIVATE_FILE_PERMISSIONS', 'ARCHIVE_SECRET'),
    'PRIVATE_KEYS': ('PRIVATE_FILE_REQUIRED', 'PRIVATE_FILE_PERMISSIONS', 'KEY_VERSION',
                     'KEY_INVALID', 'MISSING_KEYS', 'PRIVATE_DIRECTORY_REQUIRED', 'UNSAFE_DIRECTORY'),
}
DIAGNOSTIC_CODES = frozenset(_ACTIONS) | frozenset(
    label + '/' + detail for label, details in _DETAILS.items() for detail in details)


def _problem(exc, label):
    # Never forward an exception message, file name, or arbitrary code to an issue report.
    if isinstance(exc, Invalid):
        code = str(exc)
        if label in _DETAILS:
            code = label + '/' + code
        if code in DIAGNOSTIC_CODES:
            return code
    return label


def _draft(path):
    """Only read incomplete non-secret fields for guidance. Never authorize from a draft."""
    try:
        doc = parse(private_file(path).read_bytes())
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _check_host(home, problems):
    from sdk_bundle import verified_sdk
    if not sys.platform.startswith('linux'):
        problems.append('LINUX_HOST_REQUIRED')
    if not os.access(OPENSSL, os.X_OK):
        problems.append('OPENSSL_REQUIRED')
    # Check presence and permissions independently, even when approval is incomplete.
    for check, label in [(verified_sdk, 'SDK_REQUIRED'), (key_map, 'PRIVATE_KEYS'),
                         (lambda root: private_file(root/'archive.secret'), 'ARCHIVE_SECRET')]:
        try:
            check(home)
        except Exception as exc:
            problems.append(_problem(exc, label))
    if problems:
        return False
    try:
        secret(home)
    except Exception as exc:
        problems.append(_problem(exc, 'ARCHIVE_SECRET'))
    try:
        for key in key_map(home).values():
            rc = subprocess.run([OPENSSL, 'rsa', '-in', str(key), '-passin', 'pass:',
                                 '-check', '-noout'], env={}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=10).returncode
            require(rc == 0, 'KEY_INVALID')
    except Exception as exc:
        problems.append(_problem(exc, 'PRIVATE_KEYS'))
    return True


def doctor(home, live=True):
    """Local checks only. An issue may include public_report, never the complete result."""
    problems, pending = [], []
    result = dict(connected=False, not_verified=pending)
    try:
        cfg = read_config(home)
        result['profile_sha256'] = profile(cfg)
        authorized(home, cfg, live)
    except Exception as exc:
        problems.append(_problem(exc, 'PROFILE_OR_APPROVAL'))
        # Accumulate dependent steps without validating a hash against an incomplete profile.
        cfg = _draft(home/'profile.json')
        approval = _draft(home/'approval.json')
        if not token(cfg.get('corp')):
            problems.append('CORP_REQUIRED')
        if not token(cfg.get('scope')):
            problems.append('SCOPE_REQUIRED')
        full = cfg.get('all_api') is True
        if not full and not (cfg.get('rooms') or cfg.get('direct_pairs')):
            problems.append('EMPTY_SCOPE')
        if not result.get('profile_sha256') or approval.get('approved_profile') != result['profile_sha256']:
            problems.append('PROFILE_APPROVAL_REQUIRED')
        if approval.get('all_api_authorized', False) is not full:
            problems.append('ALL_API_APPROVAL')
        if not _page_approval_ok(approval, live):
            problems.append('PAGE_DECRYPTION_APPROVAL')
        if live and not token(approval.get('archive_userid')):
            problems.append('ARCHIVE_MEMBER_REQUIRED')
    if cfg.get('rooms') or 'EMPTY_SCOPE' in problems:
        pending.append('群名不能代替 roomid。请与获准的原始标识和已知测试消息核对，避免零纳入。')
    if live:
        if not _check_host(home, problems):
            pending.append('当前只检查凭据文件是否存在及权限。补齐配置、授权和环境后再检查内容。')
        pending.extend([
            '直连时逐条解密后才按会话筛选入库。请分别核准主机整页解密权限和入库范围。'
            '任一项未确认时勿直连，改用已获准的隔离快照或离线演示。',
            '管理员另核存档开通、告知同意、成员生效和可信出口 IP。',
            '自动入口需 Linux x86_64 或 ARM64。未加载 SDK，未验证企微连接、解密或附件。',
            '需能直接访问官方服务。强制代理或专用 CA 请先核对网络适配，勿绕过企业策略。',
        ])
    else:
        pending.append('尚未读取快照。核准来源后使用 sync 校验并建立本地副本。')
    codes = list(dict.fromkeys(problems))
    result.update(ready=not codes, blockers=codes,
                  actions={code: _ACTIONS[code.split('/')[0]] for code in codes},
                  public_report=dict(mode='live' if live else 'snapshot', codes=codes.copy()))
    return result


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(endpoint, query, data=None):
    """Only call the fixed official origin. Discard response messages and transport details."""
    url = 'https://qyapi.weixin.qq.com/cgi-bin/' + endpoint + '?' + urllib.parse.urlencode(query)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(url, data, headers={'Content-Type':'application/json'})
    try:
        with opener.open(req, timeout=20) as response:
            result = parse(response.read(4 * 1024**2))
        code = result.get('errcode', 0)
        require(type(code) is int and 0 <= code < 10**9, 'API_SCHEMA')
        require(code == 0, 'WECOM_API_' + str(code))
        return result
    except Invalid:
        raise
    except Exception:
        raise Invalid('API_TRANSPORT_OR_SCHEMA') from None


def entitlement(corp, credential, member):
    result = _request('gettoken', dict(corpid=corp, corpsecret=credential))
    access = result.get('access_token')
    require(token(access), 'TOKEN_MISSING')
    permit = _request('msgaudit/get_permit_user_list', dict(access_token=access), b'{}')
    require(isinstance(permit.get('ids'), list) and member in permit['ids'],
            'ARCHIVE_MEMBER_NOT_EFFECTIVE')
