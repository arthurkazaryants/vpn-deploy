import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('recovery', Path(__file__).resolve().parents[1] / 'tools/vpn_recovery.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.d = types.SimpleNamespace(ROOT=self.root / 'xray', XRAY='xray-pin', PIN='mosdns-pin',
            domain_policy=lambda values: {'domain:xn--p1ai' if v == 'domain:рф' else v for v in values})
        self.i = types.SimpleNamespace(REPO=self.root / 'git', base_config=lambda cfg: None)
        self.data = {'format': 1, 'role': 'standalone', 'xray': 'xray-pin', 'mosdns': None,
                     'config': {'outbounds': [{'tag': 'direct', 'protocol': 'freedom'},
                                              {'tag': 'blocked', 'protocol': 'blackhole'}]},
                     'template': 'vless://synthetic@old.example:443?type=xhttp#test', 'domains': []}

    def test_pin_and_role(self):
        self.assertEqual(r.validate(self.d, self.i, self.data), self.data)
        self.data['xray'] = 'wrong'
        with self.assertRaisesRegex(RuntimeError, 'Xray pin'):
            r.validate(self.d, self.i, self.data)

    def test_gateway_policy_mismatch(self):
        self.data.update(role='gateway', mosdns=self.d.PIN, domains=['domain:ru'])
        self.data['config']['routing'] = {'rules': [{'outboundTag': 'direct', 'domain': ['domain:ru', 'domain:рф']}]}
        with self.assertRaisesRegex(RuntimeError, 'domain policy mismatch'):
            r.validate(self.d, self.i, self.data)

    def test_host_rewrite_keeps_identity(self):
        self.assertEqual(r.client_host(self.data['template'], None), self.data['template'])
        self.assertEqual(r.client_host(self.data['template'], 'new.example'),
                         'vless://synthetic@new.example:443?type=xhttp#test')
        with self.assertRaisesRegex(RuntimeError, 'invalid client hostname'):
            r.client_host(self.data['template'], 'https://example.com')

    def test_no_backup_in_git_or_working_directory(self):
        for parent in (self.i.REPO, self.d.ROOT, self.root / 'xray-test'):
            with self.assertRaisesRegex(RuntimeError, 'outside Git'):
                r.location(parent / 'secret.gpg', self.i.REPO, self.d.ROOT)

    def test_atomic_no_overwrite(self):
        p = self.root / 'backup.gpg'
        # Exercise file creation with a synthetic root-owned directory check.
        st = self.root.stat()
        with patch.object(r.Path, 'stat', autospec=True, side_effect=self._root_stat(st)):
            r.save(p, b'encrypted-test')
            with self.assertRaisesRegex(RuntimeError, 'already exists'):
                r.save(p, b'changed')
        self.assertEqual(p.read_bytes(), b'encrypted-test')
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.glob('.vpn-backup-*')), [])

    def _root_stat(self, st):
        original = Path.stat
        def side_effect(path, *args, **kwargs):
            if path == self.root:
                return types.SimpleNamespace(st_uid=0, st_mode=st.st_mode)
            return original(path, *args, **kwargs)
        return side_effect

    @unittest.skipUnless(shutil.which('gpg'), 'GPG not installed')
    def test_real_encryption_roundtrip_and_corruption(self):
        # Synthetic password only; inject loopback pinentry in test, never in production.
        home = self.root / 'gpg'
        home.mkdir(mode=0o700)
        real_run = subprocess.run
        def run(args, **kwargs):
            args = [args[0], '--homedir', str(home), '--batch', '--pinentry-mode', 'loopback',
                    '--passphrase', 'synthetic-test-password', *args[1:]]
            return real_run(args, **kwargs)
        raw = json.dumps(self.data).encode()
        with patch.object(r.subprocess, 'run', side_effect=run):
            encrypted = r.gpg(raw)
            self.assertNotIn(b'vless://synthetic', encrypted)
            self.assertEqual(r.gpg(encrypted, decrypt=True), raw)
            broken = bytearray(encrypted)
            broken[-10] ^= 1
            with self.assertRaises(RuntimeError):
                r.gpg(bytes(broken), decrypt=True)

    def test_missing_confirmation(self):
        for command, flag in [('restore', 'confirm_restore'), ('rollback', 'confirm_rollback')]:
            args = types.SimpleNamespace(command=command, file=self.root / 'backup.gpg', **{flag: False})
            with patch.object(r.os, 'geteuid', return_value=0), patch.object(r, 'read') as read:
                with self.assertRaisesRegex(RuntimeError, 'requires --confirm'):
                    r.execute(self.d, self.i, args)
                read.assert_not_called()


if __name__ == '__main__':
    unittest.main()
