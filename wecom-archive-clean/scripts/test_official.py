"""Synthetic SDK calls only. No SDK, credentials, key material or network needed."""
import ctypes as C
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import official
from archive import Invalid
from bridge import pull_one
from official import OfficialProvider


class ProviderTest(unittest.TestCase):
    def setUp(self):
        self.lib = Mock()
        self.lib.NewSdk.return_value = 10
        self.lib.Init.return_value = 0
        self.lib.GetChatData.return_value = 0
        self.lib.DecryptData.return_value = 0
        self.lib.GetMediaData.return_value = 0
        self.approval = Mock(return_value=True)
        self.lookup = Mock(return_value='synthetic')
        self.permit = Mock(return_value=True)
        for op in (patch.object(official, '_load', return_value=self.lib),
                   patch.object(official, '_checked', side_effect=lambda p, **k: str(p))):
            op.start()
            self.addCleanup(op.stop)

    def provider(self, **overrides):
        cfg = dict(sdk_path='mocklib', sdk_major=4, resolve_secret=self.lookup, key_versions={2: 'key2'},
                   authorize=self.approval, permitted=self.permit)
        cfg.update(overrides)
        return OfficialProvider('example', 'scope-v1', **cfg)

    def slices(self, *objects):
        raw = [json.dumps(value).encode() + b'\0' for value in objects]
        self.lib.GetContentFromSlice.side_effect = raw
        self.lib.GetSliceLen.side_effect = [len(value) for value in raw]

    def test_permission_before_credential_access(self):
        self.approval.return_value = 1
        with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'), self.provider():
            self.fail('unexpected open')
        official._load.assert_not_called()
        self.lookup.assert_not_called()

    def test_context_and_recheck(self):
        with self.provider() as p:
            self.assertIs(p.recheck(), True)
            self.permit.return_value = False
            self.assertIs(p.permitted({}), False)
            self.permit.return_value = None
            with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'):
                p.permitted({})
            self.approval.return_value = False
            with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'):
                p.page(0, 1)
            with self.assertRaisesRegex(Invalid, 'SCOPE_UNCERTAIN'):
                list(p.chunks('fixture'))
            self.lib.GetChatData.assert_not_called()
            self.lib.GetMediaData.assert_not_called()
        self.lib.DestroySdk.assert_called_once_with(10)
        with self.assertRaisesRegex(Invalid, 'PROVIDER_CLOSED'):
            p.page(0, 1)

    def test_init_abi(self):
        for major, cert, extra in [(3, '', ()), (4, '', (b'',)), (4, 'ca', (b'ca',))]:
            with self.provider(sdk_major=major, cert_path=cert):
                self.lib.Init.assert_called_with(10, b'example', b'synthetic', *extra)
        with self.assertRaisesRegex(Invalid, 'SDK_CERT'):
            self.provider(sdk_major=3, cert_path='ca')
        with self.assertRaisesRegex(Invalid, 'SDK_MAJOR'):
            self.provider(sdk_major=5)
        self.lib.Init.return_value = 1
        with self.assertRaisesRegex(Invalid, 'SDK_INIT_1'), self.provider():
            self.fail('unexpected open')
        self.assertEqual(4, self.lib.DestroySdk.call_count)

    def test_real_page_contract_with_mock_key_unwrap(self):
        row = dict(seq=2**32 + 7, msgid='sample', publickey_ver=2, encrypt_random_key='eA==',
                   encrypt_chat_msg='synthetic')
        message = dict(msgid='sample', msgtype='text', text=dict(content='example'))
        self.slices(dict(errcode=0, chatdata=[row]), message)
        with tempfile.TemporaryDirectory() as root, self.provider() as p, \
                patch.object(official.subprocess, 'run', return_value=Mock(returncode=0, stdout=b'k')) as run:
            result = pull_one(Path(root)/'source', p, 1)
            self.assertEqual((1, row['seq']), (result['included'], result['seq']))
            self.lib.DecryptData.assert_called_once_with(b'k', b'synthetic', self.lib.NewSlice.return_value)
            self.assertIn('key2', run.call_args.args[0])
            self.assertEqual(b'x', run.call_args.kwargs['input'])
            self.assertEqual(2, self.lib.FreeSlice.call_count)

    def test_unknown_key_not_replaced(self):
        with self.provider() as p, patch.object(official.subprocess, 'run') as run:
            for version in (True, '2', 1, None):
                with self.assertRaisesRegex(Invalid, 'MISSING_KEY_VERSION'):
                    p.decrypt(dict(publickey_ver=version))
            run.assert_not_called()
            self.lib.DecryptData.assert_not_called()

    def test_malformed_page_is_not_an_empty_page(self):
        self.slices(dict(errcode=5, chatdata=[]), dict(errcode=0), dict(errcode=0, chatdata=[]))
        with self.provider() as p:
            for after, limit in [(-1, 1), (2**63, 1), (0, 1001), (0, True)]:
                with self.assertRaisesRegex(Invalid, 'PAGE_LIMIT'):
                    p.page(after, limit)
            with self.assertRaisesRegex(Invalid, 'SDK_PAGE_ERROR'):
                p.page(0, 1)
            with self.assertRaisesRegex(Invalid, 'PAGE_SCHEMA'):
                p.page(0, 1)
            self.assertEqual([], p.page(0, 1))

    def test_binary_chunks_and_final_receipt(self):
        self.lib.GetData.side_effect = [b'a\0b', b'c']
        self.lib.GetDataLen.side_effect = [3, 1]
        self.lib.IsMediaDataFinish.side_effect = [0, 1]
        self.lib.GetOutIndexBuf.return_value = b'next'
        self.lib.GetIndexLen.return_value = 4
        with tempfile.TemporaryDirectory() as root, self.provider() as p:
            path = Path(root)/'item'
            data = p.chunks('fixture')
            path.write_bytes(next(data))
            self.assertFalse(p.verify('fixture', path))
            path.write_bytes(path.read_bytes() + b''.join(data))
            self.assertEqual(path.read_bytes(), b'a\0bc')
            self.assertTrue(p.verify('fixture', path))
            self.assertFalse(p.verify('fixture', path))
            self.assertEqual([b'', b'next'], [c.args[1] for c in self.lib.GetMediaData.call_args_list])
            self.assertEqual(2, self.lib.FreeMediaData.call_count)

    def test_expiry_and_cycle(self):
        self.lib.GetMediaData.side_effect = [10010, 0, 0]
        self.lib.GetData.return_value = b'a'
        self.lib.GetDataLen.return_value = 1
        self.lib.IsMediaDataFinish.return_value = 0
        self.lib.GetOutIndexBuf.return_value = b'z'
        self.lib.GetIndexLen.return_value = 1
        with self.provider() as p:
            for error in ('SDK_MEDIA_10010', 'MEDIA_NO_PROGRESS'):
                with self.assertRaisesRegex(Invalid, error):
                    list(p.chunks('fixture'))
            self.assertEqual(3, self.lib.FreeMediaData.call_count)


class NativeBindings(unittest.TestCase):
    def test_versioned_length_signatures(self):
        resource = Mock()
        resource.getrlimit.return_value = (0, 0)
        with patch.dict(sys.modules, {'resource': resource}), patch.object(sys, 'platform', 'linux'), \
                patch.object(official, '_checked'), patch.object(C, 'CDLL'), \
                patch.object(os, 'RTLD_LOCAL', 0, create=True):
            for major, length in [(3, C.c_int), (4, C.c_uint64)]:
                lib = official._load('mocklib', major)
                self.assertEqual(major, len(lib.Init.argtypes))
                self.assertIs(length, lib.GetDataLen.restype)
                self.assertIs(length, lib.GetIndexLen.restype)
                self.assertIs(C.c_void_p, lib.GetData.restype)

    @unittest.skipUnless(os.name == 'posix', 'requires POSIX file modes')
    def test_private_file_permissions(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root).resolve()/'synthetic'
            path.touch(mode=0o600)
            self.assertEqual(str(path), official._checked(path, private=True))
            linked = path.with_name('link')
            linked.symlink_to(path)
            with self.assertRaisesRegex(Invalid, 'FILE_PERMISSIONS'):
                official._checked(linked, private=True)
            path.chmod(0o644)
            with self.assertRaisesRegex(Invalid, 'FILE_PERMISSIONS'):
                official._checked(path, private=True)


if __name__ == '__main__':
    unittest.main()
