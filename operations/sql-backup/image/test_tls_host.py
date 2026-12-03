import base64
from contextlib import nullcontext
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

IMAGE = Path(__file__).resolve().parent
sys.path[:0] = [str(IMAGE), str(IMAGE.parent)]
import tls_host


class InstallTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.root = Path(folder) / 'tls'
        self.root.mkdir()
        self.host = Mock(sql_user=SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid()))
        self.host.remaining.return_value = 120
        self.host.checked.side_effect = lambda *args, **kw: kw['input'] if 'input' in kw else (
            b'key fixture' if args[1] == 'genpkey' else b'csr fixture')
        self.host.run.return_value = SimpleNamespace(returncode=1)
        self.scope = {'instanceId': 'i-'+'a'*17, 'generation': 4, 'operationId': 'fixture.prepare',
                      'provisioningId': 'fixture', 'mode': 'RECOVER', 'caDerSha256': tls_host.sha(b'fixture-root'),
                      'renewBeforeDays': 30}
        self.enterContext(patch.object(tls_host, 'public_file', lambda path: path.read_bytes()))
        self.enterContext(patch.object(tls_host.storage, 'owned_directory'))
        self.enterContext(patch.object(tls_host, 'directory',
                                     lambda path, mode, *args: path.mkdir(mode=mode, exist_ok=True)))
        self.enterContext(patch.object(tls_host.os, 'chown'))
        self.enterContext(patch.object(tls_host, 'inhibited_backup', lambda: nullcontext()))
        self.enterContext(patch.object(tls_host, 'current', self.read_current))

    def read_current(self, root):
        link = root / 'current'
        return root / os.readlink(link) if link.is_symlink() else None

    def artifact(self, scope):
        csr = tls_host.prepare(self.host, self.root, scope)
        fields = {key: csr[key] for key in ('bindingSha256', 'csrSha256')}
        return dict(fields, rootDer=base64.b64encode(b'fixture-root').decode(),
                    certificateDer=base64.b64encode(b'fixture-leaf').decode())

    def test_repeat_csr_does_not_generate_second_key(self):
        first = tls_host.prepare(self.host, self.root, self.scope)
        second = tls_host.prepare(self.host, self.root, self.scope)
        self.assertEqual(first, second)
        generates = [call for call in self.host.checked.call_args_list if call.args[:2] == ('openssl', 'genpkey')]
        self.assertEqual(1, len(generates))

    def test_installer_recovers_interruption_after_atomic_switch(self):
        artifact = self.artifact(self.scope)
        actual_switch = tls_host.switch

        def interrupted(root, pair):
            actual_switch(root, pair)
            raise InterruptedError()

        with patch.object(tls_host, 'switch', interrupted), self.assertRaises(InterruptedError):
            tls_host.install(self.host, self.root, self.scope, artifact)
        result = tls_host.install(self.host, self.root, self.scope, artifact)
        self.assertEqual('TLS_INSTALLED', result['status'])
        self.assertEqual(self.read_current(self.root), tls_host.pair_for(self.root, self.scope))
        self.host.restart_sql.assert_not_called()

    def test_renewal_failure_restores_same_instance_previous_pair(self):
        tls_host.install(self.host, self.root, self.scope, self.artifact(self.scope))
        previous = self.read_current(self.root)
        maintenance = dict(self.scope, mode='MAINTENANCE', operationId='fixture.renew')
        artifact = self.artifact(maintenance)
        self.host.tls_live.side_effect = lambda pair: pair == previous
        with patch.object(tls_host, 'wait_for_pair', side_effect=lambda host, pair, _: host.tls_live(pair)):
            result = tls_host.install(self.host, self.root, maintenance, artifact)
        self.assertEqual('TLS_ROLLED_BACK', result['status'])
        self.assertEqual(previous, self.read_current(self.root))
        self.assertEqual(2, self.host.restart_sql.call_count)

    def test_renewal_refuses_unneeded_rotation_and_wrong_root(self):
        tls_host.install(self.host, self.root, self.scope, self.artifact(self.scope))
        maintenance = dict(self.scope, mode='MAINTENANCE', operationId='fixture.renew')
        self.host.run.return_value = SimpleNamespace(returncode=0)
        self.assertEqual('TLS_RENEWAL_NOT_DUE', tls_host.prepare(self.host, self.root, maintenance)['status'])
        self.host.run.return_value = SimpleNamespace(returncode=1)
        artifact = dict(self.artifact(maintenance), rootDer=base64.b64encode(b'wrong').decode())
        with self.assertRaisesRegex(tls_host.storage.StorageError, 'TLS_INSTALL_CERTIFICATE_INVALID'):
            tls_host.install(self.host, self.root, maintenance, artifact)
        self.host.restart_sql.assert_not_called()
