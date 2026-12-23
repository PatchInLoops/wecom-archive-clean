"""Offline safety checks for the public feedback preview."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import feedback


class FeedbackPreview(unittest.TestCase):
    def preview(self, *args):
        out = StringIO()
        err = StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = feedback.main(args)
        return status, out.getvalue(), err.getvalue()

    def test_defaults_and_help(self):
        rc, out, err = self.preview()
        self.assertEqual((rc, err), (0, ''))
        self.assertIn('wecom-archive-clean 0.3.0-beta.4', out)
        self.assertIn('Python ' + '.'.join(map(str, sys.version_info[:3])), out)
        self.assertIn('阶段 other', out)
        self.assertNotIn('错误代号', out)
        self.assertIn('手动复制', self.preview('--help')[1])

    def test_manual_report_for_permission_and_collection(self):
        from setup_host import DIAGNOSTIC_CODES
        self.assertLessEqual(DIAGNOSTIC_CODES, feedback.CODES)
        for stage, code in [('doctor', 'PROFILE'), ('doctor', 'SDK_REQUIRED/SDK_UNSUPPORTED_HOST'),
                            ('run', 'FIRST_MATCH_REQUIRED'), ('run', 'FIRST_MATCH_BUDGET'),
                            ('clean', 'UNSUPPORTED_TYPE'), ('sync', 'VERIFY_RECALL'),
                            ('clean', 'RECHECK_HELD_REVIEWS'), ('sync', 'VERIFY_SCOPE'),
                            ('other', 'OTHER')]:
            rc, out, err = self.preview('--stage', stage, '--code', code)
            self.assertEqual((rc, err), (0, ''))
            self.assertIn('阶段 ' + stage, out)
            self.assertIn('错误代号 ' + code, out)

    def test_rejected_inputs_are_never_echoed(self):
        marker = 'fictional-private-label'
        for args in [('--home', marker), ('--code', marker), ('--stage', marker),
                     ('--code', 'SDK_MEDIA_123456789'), ('--code', 'WECOM_API_123456789'),
                     ('--stage', 'run', '--stage', 'sync'), ('--stage',), ('--unknown',),
                     ('--code', 'PROFILE\n' + marker), (marker + '/profile.json',)]:
            rc, out, err = self.preview(*args)
            self.assertEqual((rc, out), (2, ''))
            self.assertNotIn(marker, err)
            self.assertNotIn('123456789', err)

    def test_no_file_or_network_access_and_no_host_strings(self):
        private = 'fictional-host'
        with patch.object(feedback.sys, 'platform', private), \
                patch.object(os, 'uname', return_value=SimpleNamespace(machine=private), create=True), \
                patch('builtins.open', side_effect=AssertionError), \
                patch('io.open', side_effect=AssertionError), \
                patch('socket.socket', side_effect=AssertionError):
            rc, out, err = self.preview('--stage', 'sync')
        self.assertEqual((rc, err), (0, ''))
        self.assertNotIn(private, out)
        self.assertIn('其他 其他', out)

    def test_cli_in_private_folder_without_reading_or_writing_state(self):
        script = Path(feedback.__file__).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            marker = 'synthetic-marker'
            private = Path(tmp)/'archive.secret'
            private.write_text(marker, encoding='utf-8')
            result = subprocess.run([sys.executable, '-B', str(script), '--stage', 'doctor'],
                                    cwd=tmp, capture_output=True, timeout=10,
                                    env=dict(os.environ, PYTHONIOENCODING='utf-8', CORP=marker))
            self.assertEqual(result.returncode, 0)
            for value in (marker, tmp):
                self.assertNotIn(value, (result.stdout + result.stderr).decode('utf-8'))
            self.assertEqual(set(Path(tmp).iterdir()), {private})
            self.assertEqual(private.read_text(encoding='utf-8'), marker)
