"""Opt-in installer for pinned WeCom v4 C libraries. Importing never downloads or loads."""
import hashlib
import http.client
import io
import os
import platform
import tarfile
import tempfile
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

from archive import Invalid, file_sha, private_dir, require

LIBRARY = 'libWeWorkFinanceSdk_C.so'
MAX_LIBRARY = 16 * 1024 * 1024


class Release(NamedTuple):
    url: str
    size: int
    sha256: str
    library_sha256: str


# Hashes measured from the specified releases, not publisher signatures.
RELEASES = {
    'x86_64': Release(
        'https://wwcdn.weixin.qq.com/node/wwcomm/sdk_x86_v4_20261022.113b0111.tgz',
        4983591, 'afad1dddd4c490dba0c5e9e027d9139491f6aa8fde4a2c22b2d6276c0e5cdc04',
        'd6738cc1c0182d7c89ddad8fd492fac1a6fac111a8efb32d65f9778917501cc2'),
    'aarch64': Release(
        'https://wwcdn.weixin.qq.com/node/wwcomm/sdk_arm_v4_20261022.4ce4e9d4.tgz',
        6064693, 'ae19f8838c5aad5c9c97a1f41f4e6033f4b07b49c6c14c83cc0429a2ecb44602',
        '30f2a637d6bc0e47a81ec49d6f5d15dbe009ac5682a3c3a44d68024665f74655'),
}


def _release():
    arch = platform.machine().lower()
    arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(arch, arch)
    require(platform.system() == 'Linux' and arch in RELEASES, 'SDK_UNSUPPORTED_HOST')
    return RELEASES[arch]


def _download(release):
    url = urlsplit(release.url)
    require(url.scheme == 'https' and url.netloc == 'wwcdn.weixin.qq.com', 'SDK_SOURCE')
    client = http.client.HTTPSConnection(url.netloc, timeout=20)
    try:
        # A single fixed GET, no redirect handling, credentials, cookies or local metadata.
        client.request('GET', url.path)
        with client.getresponse() as response:
            require(response.status == 200, 'SDK_HTTP')
            require(response.getheader('Content-Length') in (None, str(release.size)),
                    'SDK_BUNDLE_SIZE')
            return response.read(release.size + 1)
    except (OSError, http.client.HTTPException):
        raise Invalid('SDK_DOWNLOAD') from None
    finally:
        client.close()


def _library(release, bundle):
    if bundle is None:
        data = _download(release)
    else:
        path = Path(bundle)
        require(not path.is_symlink() and path.is_file(), 'SDK_BUNDLE_PATH')
        with path.open('rb') as stream:
            data = stream.read(release.size + 1)
    require(len(data) == release.size, 'SDK_BUNDLE_SIZE')
    require(hashlib.sha256(data).hexdigest() == release.sha256, 'SDK_BUNDLE_HASH')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        members = [item for item in archive if item.name == 'C_sdk/' + LIBRARY]
        require(len(members) == 1 and members[0].isfile() and
                0 < members[0].size <= MAX_LIBRARY, 'SDK_MEMBER')
        with archive.extractfile(members[0]) as stream:
            library = stream.read(MAX_LIBRARY + 1)
    require(hashlib.sha256(library).hexdigest() == release.library_sha256, 'SDK_LIBRARY_HASH')
    return library


def verified_sdk(home):
    """Return only the approved host-specific binary. Never fetch or install here."""
    release = _release()
    home = Path(home)
    path = home / LIBRARY
    try:
        require(home.is_dir() and path.is_file() and not path.is_symlink(), 'SDK_NOT_INSTALLED')
        private_dir(home)
        st = path.stat()
        require(st.st_nlink == 1 and 0 < st.st_size <= MAX_LIBRARY and
                st.st_uid in (0, home.stat().st_uid) and
                (os.name != 'posix' or not st.st_mode & 0o022), 'SDK_LIBRARY_PATH')
        require(file_sha(path) == release.library_sha256, 'SDK_LIBRARY_HASH')
        return path.resolve(strict=True)
    except OSError:
        raise Invalid('SDK_READ') from None


def install(home, bundle=None):
    """Explicit installation only. A verified existing copy needs no network."""
    release = _release()
    home = Path(home)
    target = home / LIBRARY
    try:
        private_dir(home)
        if target.exists() or target.is_symlink():
            path = verified_sdk(home)
            if bundle is not None:
                _library(release, bundle)
            return path
        data = _library(release, bundle)
        fd, name = tempfile.mkstemp(dir=home)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            # Atomic create without overwriting a concurrent install or any other file.
            os.link(name, target)
        finally:
            Path(name).unlink(missing_ok=True)
        return verified_sdk(home)
    except (OSError, tarfile.TarError, EOFError):
        raise Invalid('SDK_INSTALL') from None
