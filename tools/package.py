"""Create source-only ZIP archives from an explicit list. Never walk a data directory for inclusion."""
import argparse
import hashlib
import io
from pathlib import Path
import re
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

VERSION = '0.3.0-beta.5'
NAME = 'wecom-archive-clean'
# Pin the MIT grant and attribution, tolerating whitespace differences across checkouts.
LICENSE_SHA256 = '9c76cecc0eb0c6ea93631e64e1ed25f8919b9c083fa93828fe0b04892c6938e7'
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = """
archive bridge clean context_signals demo evidence feedback locks official receive sdk_bundle setup_host start wecom_parts
test_acceptance test_bridge test_context_signals test_diagnostics test_evidence test_export_recall test_refresh test_feedback test_first_run test_locks test_occurrences test_official test_pipeline test_receive test_revisions test_sdk_bundle test_start
""".split()
SKILL = {'LICENSE', 'SKILL.md', 'agents/openai.yaml', 'references/cleaning.md', 'references/connector.md',
         'references/live.md'} | {'scripts/' + s + '.py' for s in SCRIPTS}
REPO = {NAME + '/' + f for f in SKILL} | {'LICENSE', 'README.md', '.gitignore', '.github/workflows/test.yml',
    'tools/package.py', 'CHANGELOG.md', 'CONTRIBUTING.md', 'SECURITY.md',
    '.github/ISSUE_TEMPLATE/bug_report.yml', '.github/ISSUE_TEMPLATE/feature_request.yml'}
SENSITIVE = re.compile(
    r'-----BEGIN (?:RSA |OPENSSH |EC |ENCRYPTED )?PRIVATE KEY-----|'
    r'(?:gh[pousr]_|github_pat_)[a-zA-Z0-9_]{20,}|'
    r'(?<!\w)(?:ww|wx)[a-f0-9]{16}(?!\w)|'
    r'(?<!\d)(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?|'
    r'/(?:Users|home)/[^/\s]+/|[A-Z]:\\Users\\|'
    r"""["'](?:corpsecret|archive_secret|access_token|password|private_key)["']\s*:\s*["'][^"']{12,}""",
    re.I)


def sources(root):
    paths = set()
    for path in root.rglob('*'):
        relative = path.relative_to(root)
        if relative.parts[0] == '.git':
            continue
        if path.is_symlink():
            raise ValueError('Symbolic link in release tree')
        if path.is_dir():
            continue
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError('Unexpected file type')
        paths.add(relative.as_posix())
    if paths != REPO:
        raise ValueError('Missing or unlisted files. Inspect your clean release directory.')
    files = {}
    for name in sorted(REPO):
        data = (root/name).read_bytes()
        content = data.decode('utf-8')
        if not content.strip() or b'\0' in data or SENSITIVE.search(content):
            raise ValueError('Review file before release: ' + name)
        files[name] = data
    license_text = files['LICENSE']
    if (files[NAME+'/LICENSE'] != license_text or
            hashlib.sha256(b' '.join(license_text.split())).hexdigest() != LICENSE_SHA256):
        raise ValueError('Both LICENSE files must contain the approved MIT license and attribution.')
    feedback = files[NAME+'/scripts/feedback.py'].decode('utf-8')
    if ("VERSION = '" + VERSION + "'") not in feedback or not all(
            ('v' + VERSION) in files[p].decode('utf-8')
            for p in ('README.md', 'CHANGELOG.md', NAME+'/SKILL.md')):
        raise ValueError('The package, feedback tool and release notes must agree on version.')
    return files


def build(files, repo):
    output = io.BytesIO()
    prefix = NAME + '-github/' if repo else ''
    with ZipFile(output, 'w') as archive:
        for name, data in sorted(files.items()):
            if not repo and not name.startswith(NAME+'/'):
                continue
            entry = ZipInfo(prefix + name, (2020, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=ZIP_DEFLATED)
    result = output.getvalue()
    with ZipFile(io.BytesIO(result)) as archive:
        expected = {prefix + f for f in REPO} if repo else {NAME + '/' + f for f in SKILL}
        if (archive.testzip() or len(archive.namelist()) != len(expected)
                or set(archive.namelist()) != expected
                or archive.read(prefix + NAME + '/LICENSE') != files['LICENSE']
                or (repo and archive.read(prefix + 'LICENSE') != files['LICENSE'])):
            raise ValueError('ZIP validation failed')
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    out = parser.parse_args().out.resolve()
    if out == ROOT or ROOT in out.parents:
        parser.error('Use a separate output directory outside the source tree')
    files = sources(ROOT)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    for repo in (False, True):
        target = out/(NAME + ('-github' if repo else '') + '-v' + VERSION + '.zip')
        data = build(files, repo)
        if target.is_symlink() or (target.exists() and target.read_bytes() != data):
            raise FileExistsError('Choose an empty output directory or update the version')
        if not target.exists():
            with target.open('xb') as f:
                f.write(data)
        if target.read_bytes() != data:
            raise ValueError('Readback failed')
        print(hashlib.sha256(data).hexdigest(), target.name)


if __name__ == '__main__':
    main()
