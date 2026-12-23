"""Synthetic, offline coverage for the operator-facing preflight and public error codes."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from archive import Invalid, save
from clean import profile
from demo import profile as sample
import setup_host as host


class Diagnostics(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)/'private'
        host.initialize(self.home)
        self.cfg = sample()
        self.cfg.update(corp='synthetic-local-name', rooms=['synthetic-room-id'])
        self.approval = dict(approved_profile=profile(self.cfg), archive_userid='synthetic-user',
                             all_api_authorized=False, page_decryption_authorized=True)
        # Exercise Linux-only checks without installing or loading a native library.
        for p in (patch('setup_host.sys.platform', 'linux'), patch('setup_host.os.access', return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        self.sdk = self.mock('sdk_bundle.verified_sdk', return_value='synthetic-library')
        self.network = self.mock('setup_host._request', side_effect=AssertionError('No network'))
        self.openssl = self.mock('setup_host.subprocess.run', return_value=Mock(returncode=0))

    def mock(self, name, **kwargs):
        p = patch(name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def tearDown(self):
        self.network.assert_not_called()

    def files(self):
        for path in (self.home/'archive.secret', self.home/'keys'/'1.pem'):
            path.write_text('synthetic-placeholder', encoding='utf-8')
            path.chmod(0o600)

    def check(self, live=True):
        result = host.doctor(self.home, live)
        self.assertFalse(result['connected'])
        self.assertEqual(result['ready'], not result['blockers'])
        self.assertEqual(len(result['blockers']), len(set(result['blockers'])))
        self.assertEqual(set(result['actions']), set(result['blockers']))
        self.assertTrue(set(result['blockers']) <= host.DIAGNOSTIC_CODES)
        self.assertEqual(result['public_report'], dict(mode='live' if live else 'snapshot',
                                                        codes=result['blockers']))
        for marker in (str(self.home), 'synthetic-', profile(self.cfg)):
            self.assertNotIn(marker, json.dumps(result['public_report']))
        self.assertNotIn('synthetic-', json.dumps(result))
        return result

    def test_single_diagnosis_collects_dependent_admin_tasks(self):
        self.sdk.side_effect = Invalid('SDK_NOT_INSTALLED')
        initial = self.check()
        self.assertTrue({'PROFILE', 'CORP_REQUIRED', 'SCOPE_REQUIRED', 'EMPTY_SCOPE',
                         'PROFILE_APPROVAL_REQUIRED', 'ARCHIVE_MEMBER_REQUIRED',
                         'SDK_REQUIRED/SDK_NOT_INSTALLED', 'PRIVATE_KEYS/MISSING_KEYS',
                         'ARCHIVE_SECRET/PRIVATE_FILE_REQUIRED'} <= set(initial['blockers']))
        self.assertNotIn('profile_sha256', initial)
        self.assertIn('roomid', initial['actions']['EMPTY_SCOPE'])
        self.assertIn('管理员', initial['actions']['ARCHIVE_MEMBER_REQUIRED'])
        self.assertTrue(any('代理' in line for line in initial['not_verified']))
        save(self.home/'profile.json', self.cfg)
        next_pass = self.check()
        self.assertEqual(next_pass['profile_sha256'], profile(self.cfg))
        self.assertTrue({'PROFILE_APPROVAL_REQUIRED','ARCHIVE_MEMBER_REQUIRED'} <= set(next_pass['blockers']))
        self.assertLess(set(next_pass['blockers']), set(initial['blockers']))
        save(self.home/'approval.json', dict(self.approval, archive_userid=''))
        self.assertIn('ARCHIVE_MEMBER_REQUIRED', self.check()['blockers'])

    def test_preapproval_checks_are_metadata_only(self):
        self.files()
        secret = self.mock('setup_host.secret')
        save(self.home/'profile.json', self.cfg)
        self.assertIn('PROFILE_APPROVAL_REQUIRED', self.check()['blockers'])
        save(self.home/'approval.json', dict(self.approval, approved_profile='wrong'))
        self.assertIn('PROFILE_APPROVAL_REQUIRED', self.check()['blockers'])
        save(self.home/'approval.json', self.approval)
        self.sdk.side_effect = Invalid('SDK_LIBRARY_HASH')
        self.assertIn('SDK_REQUIRED/SDK_LIBRARY_HASH', self.check()['blockers'])
        secret.assert_not_called()
        self.openssl.assert_not_called()

    def test_request_for_all_messages_does_not_hide_missing_approval(self):
        self.cfg.update(rooms=[], all_api=True)
        save(self.home/'profile.json', self.cfg)
        issues = self.check()['blockers']
        self.assertIn('PROFILE_APPROVAL_REQUIRED', issues)
        self.assertIn('ALL_API_APPROVAL', issues)
        self.assertNotIn('EMPTY_SCOPE', issues)

    def test_offline_reception_needs_no_live_member_keys_or_sdk(self):
        initial = self.check(False)
        self.assertIn('PROFILE_APPROVAL_REQUIRED', initial['blockers'])
        self.assertNotIn('ARCHIVE_MEMBER_REQUIRED', initial['blockers'])
        self.cfg.update(rooms=[], direct_pairs=[['a','b']])
        save(self.home/'profile.json', self.cfg)
        save(self.home/'approval.json', dict(self.approval, approved_profile=profile(self.cfg),
                                             archive_userid=''))
        result = self.check(False)
        self.assertTrue(result['ready'])
        self.assertTrue(any('sync' in line for line in result['not_verified']))
        self.assertFalse(any('roomid' in line for line in result['not_verified']))
        self.sdk.assert_not_called()
        self.openssl.assert_not_called()

    def test_live_requires_an_explicit_boolean_beyond_profile_and_all_api(self):
        self.files()
        secret = self.mock('setup_host.secret')
        for full in (False, True):
            self.cfg.update(rooms=[] if full else ['synthetic-room-id'], all_api=full)
            save(self.home/'profile.json', self.cfg)
            old = dict(approved_profile=profile(self.cfg), archive_userid='sample-user',
                       all_api_authorized=full)
            for record in [old] + [dict(old, page_decryption_authorized=v)
                                   for v in (False, 'true', 1, None, [], {})]:
                with self.subTest(full=full, page=record.get('page_decryption_authorized')):
                    save(self.home/'approval.json', record)
                    self.assertIn('PAGE_DECRYPTION_APPROVAL', self.check()['blockers'])
                    with self.assertRaisesRegex(Invalid, 'PAGE_DECRYPTION_APPROVAL'):
                        host.authorized(self.home, self.cfg)
                    if type(record.get('page_decryption_authorized', False)) is not bool:
                        self.assertIn('PAGE_DECRYPTION_APPROVAL', self.check(False)['blockers'])
            for record in (old, dict(old, page_decryption_authorized=False)):
                save(self.home/'approval.json', record)
                self.assertTrue(self.check(False)['ready'])
        secret.assert_not_called()
        self.openssl.assert_not_called()

    def test_invalid_page_flag_reported_alongside_profile_error_in_both_modes(self):
        save(self.home/'profile.json', self.cfg)
        old = dict(self.approval, approved_profile='outdated')
        old.pop('page_decryption_authorized')
        save(self.home/'approval.json', old)
        self.assertNotIn('PAGE_DECRYPTION_APPROVAL', self.check(False)['blockers'])
        for invalid in ('true', 1, None):
            save(self.home/'approval.json', dict(old, page_decryption_authorized=invalid))
            for live in (False, True):
                result = self.check(live)
                self.assertTrue({'PROFILE_APPROVAL_REQUIRED', 'PAGE_DECRYPTION_APPROVAL'}
                                <= set(result['blockers']))

    def test_page_decryption_never_grants_unfiltered_storage(self):
        self.cfg.update(rooms=[], all_api=True)
        save(self.home/'profile.json', self.cfg)
        save(self.home/'approval.json', dict(self.approval, approved_profile=profile(self.cfg)))
        self.assertIn('ALL_API_APPROVAL', self.check()['blockers'])
        with self.assertRaisesRegex(Invalid, 'ALL_API_APPROVAL'):
            host.authorized(self.home, self.cfg)

    def test_local_approval_does_not_attest_to_host_decryption_rights(self):
        save(self.home/'profile.json', self.cfg)
        save(self.home/'approval.json', self.approval)
        self.files()
        live = self.check()
        self.assertTrue(live['ready'])
        self.assertTrue(any('整页解密' in line and '入库范围' in line for line in live['not_verified']))
        self.assertFalse(any('整页解密' in line for line in self.check(False)['not_verified']))

    def test_approved_local_checks_do_not_claim_sdk_or_group_verification(self):
        save(self.home/'profile.json', self.cfg)
        save(self.home/'approval.json', self.approval)
        self.files()
        status = self.check()
        self.assertTrue(status['ready'])
        self.assertTrue(any('roomid' in line for line in status['not_verified']))
        self.assertTrue(any('SDK' in line for line in status['not_verified']))
        self.openssl.assert_called_once()
        self.openssl.return_value = Mock(returncode=1)
        self.assertIn('PRIVATE_KEYS/KEY_INVALID', self.check()['blockers'])

    def test_arbitrary_diagnostic_and_malformed_config_do_not_leak(self):
        (self.home/'profile.json').write_text('synthetic-invalid-json', encoding='utf-8')
        self.sdk.side_effect = Invalid('synthetic-local-name')
        status = self.check()
        self.assertIn('PROFILE_OR_APPROVAL', status['blockers'])
        self.assertIn('PROFILE_APPROVAL_REQUIRED', status['blockers'])
        self.assertIn('SDK_REQUIRED', status['blockers'])
        self.assertIn('ARCHIVE_MEMBER_REQUIRED', status['blockers'])
        self.assertNotIn('profile_sha256', status)
