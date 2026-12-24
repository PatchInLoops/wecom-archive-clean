"""本地生成 GitHub Issue 摘要。只接受固定阶段和错误代号，不读工作区，不联网。"""
import os
import sys

VERSION = '0.3.0-beta.5'
STAGES = 'install demo init doctor sdk keygen run sync clean review other'.split()
# Do not accept arbitrary identifiers, numeric suffixes, messages, paths, or logs.
CODES = frozenset("""
OTHER CORP_REQUIRED SCOPE_REQUIRED FIRST_MATCH_REQUIRED FIRST_MATCH_BUDGET FIRST_MATCH_FLAG
PROFILE PROFILE_IDS PROFILE_LIST PROFILE_OR_APPROVAL PROFILE_APPROVAL_REQUIRED
PROFILE_CHANGED PAGE_DECRYPTION_APPROVAL ALL_API_APPROVAL ARCHIVE_MEMBER_REQUIRED ARCHIVE_MEMBER_NOT_EFFECTIVE
PREVIOUS_PROFILE VERIFY_SCOPE VERIFY_RECALL RECHECK_HELD_REVIEWS
AUTHORIZATION_CHANGED SCOPE_UNCERTAIN SCOPE_BINDING EMPTY_SCOPE DIRECT_PAIR WILDCARD
BOUND_PROFILE_REQUIRED ACCESS_DENIED PRIVATE_DIRECTORY_REQUIRED PRIVATE_FILE_PERMISSIONS SIGNAL_RULE
PRIVATE_FILE_REQUIRED DATA_OUTSIDE_SKILL_REQUIRED NEW_WORKSPACE_REQUIRED JOB_BUSY
LINUX_HOST_REQUIRED OPENSSL_REQUIRED MISSING_KEYS MISSING_KEY_VERSION KEY_INVALID
KEY_EXISTS KEY_GENERATION KEY_VERSION KEY_DECRYPT_FAILED ARCHIVE_SECRET SECRET_UNAVAILABLE
ARCHIVE_SECRET/PRIVATE_FILE_REQUIRED ARCHIVE_SECRET/PRIVATE_FILE_PERMISSIONS
ARCHIVE_SECRET/ARCHIVE_SECRET PRIVATE_KEYS/MISSING_KEYS PRIVATE_KEYS/KEY_VERSION
PRIVATE_KEYS PRIVATE_KEYS/PRIVATE_DIRECTORY_REQUIRED PRIVATE_KEYS/PRIVATE_FILE_REQUIRED
PRIVATE_KEYS/UNSAFE_DIRECTORY PRIVATE_KEYS/KEY_INVALID PRIVATE_KEYS/PRIVATE_FILE_PERMISSIONS
SDK_REQUIRED SDK_REQUIRED/SDK_UNSUPPORTED_HOST SDK_REQUIRED/PRIVATE_DIRECTORY_REQUIRED
SDK_REQUIRED/SDK_READ SDK_REQUIRED/UNSAFE_DIRECTORY
SDK_REQUIRED/SDK_NOT_INSTALLED SDK_REQUIRED/SDK_LIBRARY_HASH SDK_REQUIRED/SDK_LIBRARY_PATH
SDK_UNSUPPORTED_HOST SDK_NOT_INSTALLED SDK_BUNDLE_HASH SDK_BUNDLE_SIZE SDK_LIBRARY_HASH
SDK_INSTALL SDK_HTTP SDK_DOWNLOAD SDK_OPEN_FAILED SDK_PAGE_ERROR SDK_MEDIA_10010
API_TRANSPORT_OR_SCHEMA API_SCHEMA TOKEN_MISSING DECRYPT_SCHEMA PAGE_ORDER
MESSAGE_CONFLICT DUPLICATE_OR_CURSOR MEDIA_CHECKSUM MEDIA_INCOMPLETE MEDIA_IO_FAILED
MEDIA_LOCAL_SIZE_LIMIT MEDIA_MD5_MISMATCH MEDIA_NO_PROGRESS MEDIA_SIZE_MISMATCH
MEDIA_MESSAGE_MISMATCH MEDIA_METADATA_CONFLICT MEDIA_REGRESSION CACHE_BINDING
CACHE_BUSY CACHE_CONFLICT CACHE_CHECKSUM CURSOR_REGRESSION CHECKSUM GENERATION
GENERATION_CHANGED MANIFEST MANIFEST_PATH TENANT DATABASE_BINDING OUTSIDE_PARTITION
SOURCE_SHRANK SOURCE_CHANGED BACKUP BINDING_PATH SNAPSHOT_CHANGED SQLITE_CHECK UNSUPPORTED_ITEM UNSUPPORTED_TYPE
STATE_BUSY STATE_CORRUPT NOT_REVIEWABLE STALE_REVIEW WAIVER_NOT_FOUND WAIVER_PROFILE
""".split())


def environment():
    system = {'darwin':'macOS', 'win32':'Windows', 'linux':'Linux'}.get(sys.platform, '其他')
    # Only emit canonical architecture labels. Never interpolate uname or host strings.
    if hasattr(os, 'uname'):
        cpu = os.uname().machine.lower()
    else:
        cpu = getattr(sys.implementation, '_multiarch', '').lower()
    arch = {'x86_64':'x86_64', 'amd64':'x86_64', 'win-amd64':'x86_64',
            'arm64':'arm64', 'aarch64':'arm64', 'win-arm64':'arm64',
            'i386':'x86', 'i686':'x86', 'win32':'x86'}.get(cpu, '其他')
    return system, arch


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (['--help'], ['-h']):
        print('python3 -B scripts/feedback.py [--stage doctor] [--code PROFILE]')
        print('可选阶段', ' '.join(STAGES))
        print('可选错误代号', ' '.join(sorted(CODES)))
        print('仅在本机预览。逐项检查后，手动复制到 GitHub Issue。请勿提供真实资料或附加日志。')
        return 0
    valid = {'--stage': STAGES, '--code': CODES}
    options = {}
    # Do not echo rejected arguments or the program path in diagnostics.
    for i in range(0, len(args), 2):
        key = args[i]
        if (i+1 >= len(args) or key not in valid or key in options
                or args[i+1] not in valid[key]):
            print('参数无效。用 --help 查看选项，未知代号用 OTHER。请勿传入日志或实际资料。', file=sys.stderr)
            return 2
        options[key] = args[i+1]
    system, arch = environment()
    version = '.'.join(map(str, sys.version_info[:3]))
    print('- wecom-archive-clean', VERSION)
    print('- 环境', system, arch, 'Python', version)
    print('- 阶段', options.get('--stage', 'other'))
    if '--code' in options:
        print('- 错误代号', options['--code'])
    return 0


if __name__ == '__main__':
    sys.exit(main())
