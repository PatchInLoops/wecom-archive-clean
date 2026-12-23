"""Offline onboarding including simulated official transport, local database and replay."""
from contextlib import closing, redirect_stdout, redirect_stderr
import io
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from archive import Invalid, parse, save
from clean import profile
from demo import Fictional, event, profile as sample
import demo
import setup_host as host
import start


class Onboarding(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)/'business'
        self.command('init')
        self.cfg = sample()

    def command(self, name, *args, code=0):
        stream = io.StringIO()
        with redirect_stdout(stream), redirect_stderr(stream):
            rc = start.main([name, '--home', str(self.home), *map(str, args)])
        self.assertEqual(rc, code, stream.getvalue())
        return parse(stream.getvalue())

    def approve(self, full=False, page=False):
        save(self.home/'profile.json', self.cfg)
        save(self.home/'approval.json', dict(approved_profile=profile(self.cfg),
                                             all_api_authorized=full, page_decryption_authorized=page,
                                             archive_userid='sample-user'))

    def test_new_enterprise_never_calls_api_until_configured(self):
        with patch('setup_host._request') as request:
            self.assertFalse(self.command('run', code=2)['ready'])
            save(self.home/'profile.json', self.cfg)
            self.assertIn('PROFILE_APPROVAL_REQUIRED', self.command('doctor','--offline',code=2)['blockers'])
            self.command('init')
            self.assertEqual(self.cfg, parse((self.home/'profile.json').read_bytes()))
            self.assertFalse((self.home/'raw').exists())
            request.assert_not_called()

    def test_direct_run_stops_before_network_or_secrets_without_host_confirmation(self):
        approval = self.home/'approval.json'
        self.assertIs(parse(approval.read_bytes())['page_decryption_authorized'], False)
        self.approve()
        with patch('setup_host._request') as request, patch('setup_host.secret') as secret:
            self.assertIn('PAGE_DECRYPTION_APPROVAL', self.command('run', code=2)['blockers'])
            if os.name == 'posix':
                with patch('resource.setrlimit'), patch('setup_host.doctor', return_value={'ready':True}):
                    self.assertEqual(self.command('run', code=2)['blocked'], 'PAGE_DECRYPTION_APPROVAL')
            request.assert_not_called()
            secret.assert_not_called()
        self.assertFalse((self.home/'raw').exists())

    def test_config_before_any_secret_read(self):
        with patch('setup_host.secret') as secret, patch('setup_host.subprocess.run') as openssl:
            self.command('doctor', code=2)
            secret.assert_not_called()
            openssl.assert_not_called()

    def test_keygen_failure_can_be_retried(self):
        with patch('setup_host.subprocess.run', return_value=Mock(returncode=1)):
            self.assertEqual(self.command('keygen','--version',2,code=2)['blocked'], 'KEY_GENERATION')
        self.assertFalse(list((self.home/'keys').iterdir()))

    def test_separate_all_archive_approval(self):
        self.cfg.update(rooms=[], all_api=True)
        self.approve()
        self.assertIn('ALL_API_APPROVAL', self.command('doctor','--offline',code=2)['blockers'])
        self.approve(True)
        self.assertTrue(self.command('doctor','--offline')['ready'])
        self.cfg['rooms'] = ['changed']
        with self.assertRaises(Invalid):
            profile(self.cfg)

    def test_import_real_command_with_fictional_export(self):
        root = self.home.parent/'demo'
        demo.example(root)
        self.approve()
        def sync(code=0):
            return self.command('sync', '--snapshot', root/'source'/'published', code=code)
        with patch('setup_host._request') as request:
            self.assertEqual(sync()['cleaning']['statuses']['withdrawn'], 1)
            again = sync()
            self.assertEqual(again['cleaning']['changes'], {})
            self.assertEqual(again['intake']['copied'], 0)
            self.assertEqual(again['cleaning']['generation'], again['intake']['generation'])
            self.cfg['rooms'].append('another')
            self.approve()
            self.assertEqual(sync(2)['blocked'], 'NEW_WORKSPACE_REQUIRED')
            request.assert_not_called()

    @unittest.skipUnless(os.name=='posix', 'Unix adapter')
    def test_live_command_simulated(self):
        self.approve(page=True)
        marker = 'fictional-local-only'
        (self.home/'archive.secret').write_text(marker)
        (self.home/'archive.secret').chmod(0o600)
        feed = Fictional([event(1), event(2, room='other'),
                          event(3, kind='file', value={'sdkfileid':'item'}),
                          event(5, room='', kind='revoke', value={'pre_msgid':'msg-1'})])
        def fake_page(provider, after, limit):
            provider.recheck()
            return feed.page(after, limit)

        adapter = start.ScopedProvider
        lib = Mock()
        lib.Init.return_value = 0
        responses = [dict(access_token='fake'), dict(ids=['sample-user'])] * 2
        with patch('resource.setrlimit'), patch('setup_host.doctor',return_value={'ready':True}), \
             patch('setup_host.key_map', return_value={1:'fixture-key'}), \
             patch('setup_host._request',side_effect=responses) as api, \
             patch('sdk_bundle.verified_sdk',return_value='mock.so'), \
             patch('official._checked',return_value='fixture'), patch('official._load',return_value=lib), \
             patch.object(adapter,'page',fake_page), patch.object(adapter,'decrypt',feed.decrypt), \
             patch.object(adapter,'chunks',feed.chunks), patch.object(adapter,'verify',feed.verify):
            data = self.command('run','--pages',1)
            self.assertTrue(data['more_pages'])
            self.assertEqual(data['collection']['excluded'],1)
            self.assertEqual(data['cleaning']['statuses'], dict(withdrawn=1, read_media=1, recall=1))
            self.assertNotIn(marker, str(data))
            replay = self.command('run','--repair')
            self.assertFalse(replay['decrypted_this_run'])
            self.assertFalse(replay['more_pages'])
            self.assertEqual(replay['backfill']['scanned'],3)
            self.assertEqual(replay['cleaning']['changes'],{})
            self.assertEqual([call.args[0] for call in api.call_args_list],
                             ['gettoken','msgaudit/get_permit_user_list']*2)
        with closing(sqlite3.connect(self.home/'raw'/'raw.sqlite')) as db:
            self.assertEqual(db.execute('SELECT seq FROM progress').fetchone(),(5,))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM messages').fetchone(),(3,))

    def test_no_entitlement(self):
        with patch('setup_host._request', side_effect=[dict(access_token='fake'),dict(ids=[])]):
            with self.assertRaisesRegex(Invalid, 'ARCHIVE_MEMBER_NOT_EFFECTIVE'):
                host.entitlement('example','fixture','user')

    def test_api_errors_do_not_expose_query(self):
        with patch('urllib.request.build_opener', side_effect=lambda *a: Mock(open=Mock(
                side_effect=OSError('example credential')))):
            with self.assertRaisesRegex(Invalid, '^API_TRANSPORT_OR_SCHEMA$'):
                host.entitlement('example', 'fixture','user')

    @unittest.skipUnless(os.name=='posix' and os.access(host.OPENSSL, os.X_OK), 'OpenSSL')
    def test_local_keygen_no_overwrite(self):
        answer = self.command('keygen','--version',1)
        self.assertTrue((self.home/answer['public_file']).exists())
        path = host.key_map(self.home)[1]
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual('KEY_EXISTS',self.command('keygen','--version',1,code=2)['blocked'])
        self.assertNotIn('PRIVATE_KEYS/KEY_INVALID',self.command('doctor',code=2)['blockers'])

    def test_demo(self):
        self.assertFalse(start.trial()['connected'])

    def test_no_overlap_or_stealing_lock(self):
        with start.workspace(self.home):
            self.assertEqual(self.command('init',code=2)['blocked'],'JOB_BUSY')
        with self.assertRaisesRegex(Invalid, 'DATA_OUTSIDE_SKILL_REQUIRED'):
            with start.workspace(Path(__file__).parent/'private'):
                self.fail('should not write into the skill')
