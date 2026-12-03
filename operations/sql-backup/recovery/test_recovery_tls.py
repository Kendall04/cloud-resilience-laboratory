import base64
import hashlib
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from pathlib import Path
import re

from test_same_az import (ACCOUNT, CANDIDATE, CONFIG, DATA, DEPLOYMENT, EXPIRES, FENCE, META, NOW, ORIGINAL,
                          PROBE, TLS, FakeDynamo, FakeEc2, FakeSsm, poll, request)
from recovery_adapter import Admission, DynamoReceipts, RecoveryAdapter, TlsPlan, digest, epoch
from recovery_aws import AwsRecovery, Unavailable
from tls_steps import ISSUE_PREFIX, ISSUER_SETTLE_SECONDS, PLUGIN, TlsTransport


class RecoveryTlsTests(unittest.TestCase):
    def setUp(self):
        self.ec2, self.ssm = FakeEc2(), FakeSsm()
        self.store = DynamoReceipts(FakeDynamo(), 'table')
        sts = SimpleNamespace(meta=META, get_caller_identity=lambda: {'Account': ACCOUNT})
        self.plan = TlsPlan('demo-dev-sql-tls', '3', 'f'*64,
                            f'arn:aws:lambda:us-east-1:{ACCOUNT}:function:demo-dev-sql-tls-issuer:2')
        self.admission = Admission('execution:incident', EXPIRES, DEPLOYMENT, ORIGINAL, FENCE, TLS, CONFIG,
                                   tls_plan=self.plan, probe_secret=PROBE)
        self.grant = Mock(return_value=True)
        self.transport = Mock()
        self.now = NOW
        self.adapter = RecoveryAdapter(AwsRecovery(self.ec2, self.ssm, sts), self.store,
                                       lambda _: self.admission, self.grant, tls=self.transport, clock=lambda: self.now)
        self.tls = dict(request('recover_database'), operation='provision_sql_tls',
                        operationId='incident.attempt.provision_sql_tls',
                        input={'instanceId': CANDIDATE, 'volumeId': DATA})

    def host_reply(self, payload):
        command = self.ssm.commands[-1]
        self.ssm.complete('Success', receipt=payload, command=command)
        self.ssm.invocations[command['CommandId']]['PluginName'] = PLUGIN
        scope = json.loads(base64.b64decode(command['Parameters']['BindingBase64'][0]))
        return scope

    def test_tls_uses_existing_receipts_and_reconciles_lost_issuance_and_install(self):
        launch = request()
        self.adapter.invoke(launch)
        self.assertEqual('SUCCEEDED', self.adapter.invoke(poll(launch))['status'])
        volume = request('prepare_recovery_volume')
        self.adapter.invoke(volume)
        self.adapter.invoke(poll(volume))
        self.adapter.invoke(volume)
        self.ssm.complete('Success')
        self.assertEqual('SUCCEEDED', self.adapter.invoke(poll(volume))['status'])

        self.assertEqual('IN_PROGRESS', self.adapter.invoke(self.tls)['status'])
        command = self.ssm.commands[-1]
        scope = json.loads(base64.b64decode(command['Parameters']['BindingBase64'][0]))
        csr_sha = hashlib.sha256(b'fixture-csr').hexdigest()
        self.host_reply({'bindingSha256': digest(scope), 'status': 'CSR_PREPARED',
                         'csrSha256': csr_sha, 'csrDer': base64.b64encode(b'fixture-csr').decode()})
        self.assertEqual('TLS_CSR_VERIFIED', self.adapter.invoke(poll(self.tls))['code'])
        self.transport.issue.side_effect = Unavailable('LAMBDA_ACK_LOST')
        self.assertEqual('UNKNOWN', self.adapter.invoke(self.tls)['status'])
        self.transport.receipt.return_value = {'bindingSha256': digest(scope), 'csrSha256': csr_sha,
                                                'certificateDer': 'bGVhZg==', 'rootDer': 'cm9vdA==',
                                                'notAfter': '2027-02-24T15:00:00Z'}
        self.assertEqual('TLS_CERTIFICATE_ISSUED', self.adapter.invoke(poll(self.tls))['code'])
        self.ssm.lose = True
        self.assertEqual('UNKNOWN', self.adapter.invoke(self.tls)['status'])
        self.assertEqual('IN_PROGRESS', self.adapter.invoke(self.tls)['status'])
        leaf_sha = hashlib.sha256(b'leaf').hexdigest()
        self.host_reply({'bindingSha256': digest(scope), 'status': 'TLS_INSTALLED', 'certificateSha256': leaf_sha})
        recovered = self.adapter.invoke(poll(self.tls))
        self.assertEqual('SUCCEEDED', recovered['status'])
        self.assertEqual(leaf_sha, recovered['result']['certificateSha256'])
        self.transport.issue.assert_called_once()
        self.assertEqual(['prepare-sql-csr', 'issue-sql-certificate', 'install-sql-certificate'],
                         [call.args[2] for call in self.grant.call_args_list][-3:])

    def prepared_csr(self):
        launch = request()
        self.adapter.invoke(launch)
        self.adapter.invoke(poll(launch))
        volume = request('prepare_recovery_volume')
        self.adapter.invoke(volume)
        self.adapter.invoke(poll(volume))
        self.adapter.invoke(volume)
        self.ssm.complete('Success')
        self.adapter.invoke(poll(volume))
        self.adapter.invoke(self.tls)
        scope = json.loads(base64.b64decode(self.ssm.commands[-1]['Parameters']['BindingBase64'][0]))
        self.host_reply({'bindingSha256': digest(scope), 'status': 'CSR_PREPARED',
                         'csrSha256': hashlib.sha256(b'fixture-csr').hexdigest(),
                         'csrDer': base64.b64encode(b'fixture-csr').decode()})
        self.assertEqual('TLS_CSR_VERIFIED', self.adapter.invoke(poll(self.tls))['code'])
        return scope

    def test_refused_issuance_is_not_applied_only_after_the_issuer_can_no_longer_sign(self):
        scope = self.prepared_csr()
        refused = Unavailable('TLS_ISSUER_RESULT_UNKNOWN')
        refused.remote_code = 'TLS_AUTHORIZED_CA_MISMATCH'
        self.transport.issue.side_effect = refused
        self.transport.receipt.return_value = None
        self.assertEqual('UNKNOWN', self.adapter.invoke(self.tls)['status'])
        settle = scope['deadlineEpoch'] + ISSUER_SETTLE_SECONDS
        self.now = settle - 1
        self.assertEqual('UNKNOWN', self.adapter.invoke(poll(self.tls))['status'])
        self.now = settle
        ended = self.adapter.invoke(poll(self.tls))
        self.assertEqual(('FAILED', 'TLS_ISSUANCE_NOT_APPLIED'), (ended['status'], ended['code']))
        self.assertFalse(ended['result']['certificateIssued'])
        # Nothing reaches the host after a refused issuance, and the outcome is final.
        self.assertNotIn('install-tls', [command['Parameters']['Action'][0] for command in self.ssm.commands])
        self.transport.receipt.return_value = {'certificateDer': 'bGF0ZQ=='}
        self.assertEqual('TLS_ISSUANCE_NOT_APPLIED', self.adapter.invoke(poll(self.tls))['code'])
        self.transport.issue.assert_called_once()

    def test_issuer_runs_well_within_the_settle_margin(self):
        source = (Path(__file__).resolve().parents[3] / 'terraform/infra/security/sql-tls.tf').read_text()
        block = source[source.index('resource "aws_lambda_function" "dev_sql_tls_issuer"'):]
        timeout = int(re.search(r'\n\s*timeout\s*=\s*(\d+)', block).group(1))
        self.assertLessEqual(timeout + 60, ISSUER_SETTLE_SECONDS)

    def test_tied_mount_and_authority_required(self):
        self.assertEqual('PREREQUISITE_RECEIPT_REQUIRED', self.adapter.invoke(self.tls)['code'])
        self.assertEqual([], self.ssm.arguments)
        self.grant.assert_not_called()

    def test_issuer_dispatch_id_uses_authority_compatible_hash(self):
        issue_id = 'a' * 64
        response = {'StatusCode': 200, 'Payload': io.BytesIO(json.dumps({
            'status': 'ISSUED', 'evidenceRef': ISSUE_PREFIX + issue_id}).encode())}
        client = Mock(meta=META)
        client.invoke.return_value = response
        transport = TlsTransport(client, self.store.client, 'table')
        self.assertEqual(issue_id, transport.issue(self.plan.issuer_arn, {'commandId': 'fixture'}))
