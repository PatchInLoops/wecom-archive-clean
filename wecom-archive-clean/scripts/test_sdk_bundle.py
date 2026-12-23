"""Synthetic packages and a mock HTTPS connection only."""
import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sdk_bundle as sdk
from archive import Invalid


def checksum(data):
    return hashlib.sha256(data).hexdigest()


class BundleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / 'private'
        self.bundle = self.root / 'fixture.tgz'
        self.example = b'not an executable'
        self.make_bundle()
        for name, value in [('system', 'Linux'), ('machine', 'x86_64')]:
            mock = patch.object(sdk.platform, name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)
        network = patch.object(sdk.http.client, 'HTTPSConnection')
        self.connection = network.start()
        self.addCleanup(network.stop)
        releases = patch.dict(sdk.RELEASES, {'x86_64': self.release})
        releases.start()
        self.addCleanup(releases.stop)

    def make_bundle(self, link=False):
        with tarfile.open(self.bundle, 'w:gz') as archive:
            archive.addfile(tarfile.TarInfo('../unexpected'))
            item = tarfile.TarInfo('C_sdk/' + sdk.LIBRARY)
            if link:
                item.type = tarfile.SYMTYPE
                item.linkname = '../unexpected'
            else:
                item.size = len(self.example)
            archive.addfile(item, io.BytesIO(self.example))
        data = self.bundle.read_bytes()
        self.release = sdk.Release('https://wwcdn.weixin.qq.com/fixture.tgz', len(data),
                                   checksum(data), checksum(self.example))

    def test_offline_and_no_overwrite(self):
        path = sdk.install(self.home, self.bundle)
        self.assertEqual(path, (self.home / sdk.LIBRARY).resolve())
        self.assertEqual(path.read_bytes(), self.example)
        self.assertEqual(list(self.home.iterdir()), [self.home / sdk.LIBRARY])
        self.assertFalse((self.root / 'unexpected').exists())
        self.assertEqual(sdk.install(self.home), path)
        path.write_bytes(b'changed')
        with self.assertRaisesRegex(Invalid, 'SDK_LIBRARY_HASH'):
            sdk.install(self.home, self.bundle)
        self.assertEqual(path.read_bytes(), b'changed')
        self.connection.assert_not_called()

    def test_wrong_size_or_digest(self):
        valid = self.bundle.read_bytes()
        for content, code in [(valid + b'x', 'SDK_BUNDLE_SIZE'),
                              (b'x' * len(valid), 'SDK_BUNDLE_HASH')]:
            self.bundle.write_bytes(content)
            with self.assertRaisesRegex(Invalid, code):
                sdk.install(self.home, self.bundle)
        self.bundle.write_bytes(valid)
        sdk.RELEASES['x86_64'] = self.release._replace(library_sha256=checksum(b'wrong'))
        with self.assertRaisesRegex(Invalid, 'SDK_LIBRARY_HASH'):
            sdk.install(self.home, self.bundle)
        self.assertFalse((self.home / sdk.LIBRARY).exists())

    def test_symlink_member(self):
        self.make_bundle(link=True)
        sdk.RELEASES['x86_64'] = self.release
        with self.assertRaisesRegex(Invalid, 'SDK_MEMBER'):
            sdk.install(self.home, self.bundle)

    def test_unsupported_or_not_installed(self):
        with patch.object(sdk.platform, 'system', return_value='unsupported'):
            with self.assertRaisesRegex(Invalid, 'SDK_UNSUPPORTED_HOST'):
                sdk.install(self.home)
        with self.assertRaisesRegex(Invalid, 'SDK_NOT_INSTALLED'):
            sdk.verified_sdk(self.home)
        self.connection.assert_not_called()

    def test_http_no_redirect_and_bounded_read(self):
        client = self.connection.return_value
        response = client.getresponse.return_value.__enter__.return_value
        response.status = 302
        with self.assertRaisesRegex(Invalid, 'SDK_HTTP'):
            sdk.install(self.home)
        client.request.assert_called_once_with('GET', '/fixture.tgz')
        response.read.assert_not_called()
        response.status = 200
        response.getheader.return_value = str(self.release.size)
        response.read.return_value = self.bundle.read_bytes()
        self.assertEqual(sdk.install(self.home).read_bytes(), self.example)
        response.read.assert_called_once_with(self.release.size + 1)


if __name__ == '__main__':
    unittest.main()
