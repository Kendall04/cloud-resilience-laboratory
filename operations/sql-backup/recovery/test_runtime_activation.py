import base64
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from test_same_az import (ACCOUNT, CANDIDATE, CANDIDATE_ROOT, DATA, DEADLINE, EXPIRES, FENCE, META, NOW, PROBE, ROOT,
                          SOURCE, TLS, FakeDynamo, FakeEc2, FakeSsm, poll, request)
from test_same_az import CONFIG as ORIGINAL_CONFIG, DEPLOYMENT, ORIGINAL
from test_s3_backup import BINDING, CONFIG, DESTINATION, BlankVolumeEc2
from recovery_adapter import (Admission, DynamoReceipts, Initialization, RecoveryAdapter, RuntimeActivation, TlsPlan,
                              WriterOrigin, digest, launch_token, request_key)
from recovery_aws import AwsRecovery, INITIAL_VOLUME_TAG, Unavailable
import runtime_steps
from tls_steps import PLUGIN

INIT = Initialization('commission/dev/first-writer', 'decision/dev/commission-1')
SECRET = {'secretArn': f'arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:demo/dev/db/sql-app-password-Ab12Cd',
          'versionId': 'b' * 32}
ACTIVATION = RuntimeActivation('authority/dev/promotion-reservation', SECRET)
PLAN = TlsPlan('demo-dev-sql-tls', '3', 'f' * 64,
               f'arn:aws:lambda:us-east-1:{ACCOUNT}:function:demo-dev-sql-tls-issuer:2')
STARTED = '2026-11-27T15:00:05Z'


def initial_request(action):
    inputs = {'instanceId': CANDIDATE, 'volumeId': DESTINATION}
    empty = {'kind': 'EMPTY_DATABASE', 'sourceRef': INIT.source_ref}
    if action == 'prepare_sql_instance':
        inputs = {'targetAzId': BINDING.availability_zone_id}
    elif action == 'prepare_recovery_volume':
        inputs = {'targetAzId': BINDING.availability_zone_id, 'instanceId': CANDIDATE, 'selectedSource': empty}
    elif action == 'recover_database':
        inputs['selectedSource'] = empty
    return {'schemaVersion': 1, 'command': 'START', 'environment': 'dev', 'incidentId': 'commission-1',
            'attemptId': 'attempt', 'operationId': 'commission-1.' + action, 'activeGeneration': 0,
            'candidateGeneration': 1, 'leaseEpoch': 1, 'mode': 'INITIALIZE', 'operation': action,
            'bindingRef': 'binding/dev/1', 'authorizationRef': 'authorization/dev/' + action,
            'deadlineAt': DEADLINE, 'input': inputs}


def receipt(command):
    return json.loads(base64.b64decode(command['Parameters']['BindingBase64'][0]))


def activated(binding, **changes):
    return dict({'status': 'SQL_RUNTIME_ACTIVATED', 'instanceId': binding['instanceId'], 'volumeId': binding['volumeId'],
                 'attemptId': binding['attemptId'], 'generation': binding['generation'], 'runtimeLogin': 'recovery_app',
                 'runtimeSecretVersionId': SECRET['versionId'], 'migratorLogin': 'ABSENT',
                 'migrations': runtime_steps.MIGRATIONS, 'activatedAt': STARTED}, **changes)


class Harness(unittest.TestCase):
    """One adapter over EC2, SSM and DynamoDB doubles; tests switch the admission A returns."""

    def build(self, ec2, admission):
        self.ec2, self.ssm, self.ddb = ec2, FakeSsm(), FakeDynamo()
        self.admission = admission
        self.grant = Mock(return_value=True)
        self.transport = Mock()
        sts = SimpleNamespace(meta=META, get_caller_identity=lambda: {'Account': ACCOUNT})
        self.adapter = RecoveryAdapter(AwsRecovery(ec2, self.ssm, sts), DynamoReceipts(self.ddb, 'table-arn'),
                                       lambda _: self.admission, self.grant, tls=self.transport, clock=lambda: NOW)

    def start(self, value):
        return self.adapter.invoke(value)

    def poll(self, value):
        return self.adapter.invoke(poll(value))

    def tls(self, value):
        """Drive the three TLS effects through the issuer double; the scope binds the request's generation."""
        self.assertEqual('IN_PROGRESS', self.start(value)['status'])
        command = self.ssm.commands[-1]
        scope = receipt(command)
        csr = hashlib.sha256(b'fixture-csr').hexdigest()
        self.host(command, {'bindingSha256': digest(scope), 'status': 'CSR_PREPARED', 'csrSha256': csr,
                            'csrDer': base64.b64encode(b'fixture-csr').decode()}, PLUGIN)
        self.assertEqual('TLS_CSR_VERIFIED', self.poll(value)['code'])
        self.transport.issue.side_effect = Unavailable('LAMBDA_ACK_LOST')
        self.start(value)
        self.transport.receipt.return_value = {'bindingSha256': digest(scope), 'csrSha256': csr,
                                                'certificateDer': 'bGVhZg==', 'rootDer': 'cm9vdA==',
                                                'notAfter': '2027-02-24T15:00:00Z'}
        self.assertEqual('TLS_CERTIFICATE_ISSUED', self.poll(value)['code'])
        self.start(value)
        self.host(self.ssm.commands[-1], {'bindingSha256': digest(scope), 'status': 'TLS_INSTALLED',
                                          'certificateSha256': hashlib.sha256(b'leaf').hexdigest()}, PLUGIN)
        installed = self.poll(value)
        self.assertEqual('TLS_INSTALLED', installed['code'], installed)
        return scope

    def host(self, command, payload, plugin=None, status='Success'):
        self.ssm.complete(status, receipt=payload, command=command)
        if plugin:
            self.ssm.invocations[command['CommandId']]['PluginName'] = plugin

    def actions(self):
        return [call.args[2] for call in self.grant.call_args_list]


class InitialWriterTests(Harness):
    def setUp(self):
        self.build(BlankVolumeEc2(BINDING),
                   Admission('execution:commission', EXPIRES, BINDING, None, None, replace(TLS, volume_id=DESTINATION),
                             CONFIG, tls_plan=PLAN, probe_secret=PROBE, initialization=INIT))

    def prepared(self):
        launch = initial_request('prepare_sql_instance')
        self.assertEqual('IN_PROGRESS', self.start(launch)['status'])
        self.assertEqual('SQL_INSTANCE_PREPARED', self.poll(launch)['code'])
        volume = initial_request('prepare_recovery_volume')
        self.assertEqual('IN_PROGRESS', self.start(volume)['status'])
        self.ec2.data_disk['State'] = 'available'
        self.assertEqual('EMPTY_VOLUME_VERIFIED', self.poll(volume)['code'])
        self.start(volume)
        self.assertEqual('EMPTY_ATTACHMENT_VERIFIED', self.poll(volume)['code'])
        self.start(volume)
        self.ssm.complete('Success')
        mounted = self.poll(volume)
        self.assertEqual('VOLUME_MOUNTED', mounted['code'], mounted)
        scope = self.tls(initial_request('provision_sql_tls'))
        database = initial_request('recover_database')
        self.assertEqual('IN_PROGRESS', self.start(database)['status'])
        self.ssm.complete('Success')
        verified = self.poll(database)
        self.assertEqual('SQL_DATABASE_VERIFIED', verified['code'], verified)
        return mounted, scope, verified

    def test_first_writer_uses_the_recovery_chain_on_a_new_blank_volume(self):
        mounted, scope, verified = self.prepared()
        launch, create = self.grant.call_args_list[0].args, self.grant.call_args_list[1].args
        token = launch_token(initial_request('prepare_sql_instance'), self.admission)
        self.assertEqual({'availabilityZoneId': 'use1-az1', 'provisioningId': 'attempt', 'launchClientToken': token,
                          'initializationRef': INIT.source_ref}, launch[3])
        self.assertEqual('create-empty-volume', create[2])
        self.assertEqual(INIT.source_ref, create[3]['initializationRef'])
        self.assertNotIn('sourceVolumeId', create[3])
        created = next(args for name, args in self.ec2.invocations if name == 'create_volume')
        tags = {tag['Key']: tag['Value'] for tag in created['TagSpecifications'][0]['Tags']}
        self.assertNotIn('SnapshotId', created)
        self.assertEqual(('EMPTY_DATABASE', 'sql-data', 20, True), (tags[INITIAL_VOLUME_TAG], tags['Role'],
                                                                   created['Size'], created['Encrypted']))
        mount, recover = receipt(self.ssm.commands[0]), receipt(self.ssm.commands[-1])
        self.assertEqual({'kind': 'EMPTY_DATABASE', 'operationId': created['ClientToken'],
                          'createResult': {'operationId': created['ClientToken'], 'volumeId': DESTINATION,
                                           'snapshotId': '', 'encrypted': True, 'volumeType': 'gp3'}},
                         mount['source'])
        self.assertEqual(mount['source'], recover['source'])
        self.assertEqual(['recover-database'], self.ssm.commands[-1]['Parameters']['Action'])
        self.assertEqual(('INITIALIZE', 1, DESTINATION), (scope['mode'], scope['generation'], scope['volumeId']))
        point = {'sourceKind': 'EMPTY_DATABASE', 'sourceRef': INIT.source_ref, 'decisionRef': INIT.decision_ref}
        self.assertEqual(point, mounted['result']['recoveryPoint'])
        self.assertEqual(('CHECKDB_PASSED', point), (verified['result']['sqlIntegrity'], verified['result']['recoveryPoint']))
        # BlankVolumeEc2 also fails any read of an earlier writer; only the candidate's own volume is attached.
        self.assertEqual(['run_instances', 'create_volume', 'attach_volume'], [name for name, _ in self.ec2.invocations])

    def test_schema_is_one_explicit_effect_with_a_typed_rejection(self):
        self.prepared()
        schema = initial_request('apply_sql_schema')
        self.assertEqual('IN_PROGRESS', self.start(schema)['status'])
        command = self.ssm.commands[-1]
        binding = receipt(command)
        self.assertEqual(('apply-schema', runtime_steps.APPROVED_SCHEMA_SHA256, 'attempt', DESTINATION, 1),
                         (binding['operation'], binding['schemaSha256'], binding['attemptId'], binding['volumeId'],
                          binding['generation']))
        self.assertEqual({'Action': ['apply-schema'], 'ConfigBase64': ['-'], 'ProbeBase64': ['-']},
                         {key: command['Parameters'][key] for key in ('Action', 'ConfigBase64', 'ProbeBase64')})
        dispatch = json.loads(self.ddb.items[request_key(schema)]['receipt']['S'])
        record = dispatch['dispatches']['apply-sql-schema']
        target = self.grant.call_args_list[-1].args[3]
        # The grant callback can rebuild the exact SSM input from public functions.
        self.assertEqual(record['params'], runtime_steps.command_input(self.admission, dispatch['request'], target,
                                                                      'apply_sql_schema', record['requestedAt'],
                                                                      dispatch['requestSha256']))
        self.host(command, {'status': 'FAILED', 'code': 'SCHEMA_TARGET_NOT_EMPTY'}, status='Failed')
        failed = self.poll(schema)
        self.assertEqual(('FAILED', 'SCHEMA_TARGET_NOT_EMPTY'), (failed['status'], failed['code']))
        self.assertEqual(('FAILED', 'SCHEMA_TARGET_NOT_EMPTY'), (self.start(schema)['status'], self.start(schema)['code']))
        self.assertEqual(1, sum(call.args[2] == 'apply-sql-schema' for call in self.grant.call_args_list))

    def test_schema_success_and_unconfirmed_host_results(self):
        self.prepared()
        schema = initial_request('apply_sql_schema')
        self.start(schema)
        command = self.ssm.commands[-1]
        self.host(command, {'status': 'UNKNOWN', 'code': 'SQL_SCHEMA_RESULT_UNKNOWN'}, status='Failed')
        self.assertEqual(('UNKNOWN', 'HOST_COMMAND_RESULT_UNKNOWN'), (self.poll(schema)['status'], self.poll(schema)['code']))
        applied = {'status': 'SQL_SCHEMA_APPLIED', 'instanceId': CANDIDATE, 'volumeId': DESTINATION, 'attemptId': 'attempt',
                   'schemaSha256': runtime_steps.APPROVED_SCHEMA_SHA256, 'migrations': runtime_steps.MIGRATIONS}
        self.host(command, dict(applied, schemaSha256='0' * 64))
        self.assertEqual('SSM_HOST_RECEIPT_INVALID', self.poll(schema)['code'])
        self.host(command, applied)
        done = self.poll(schema)
        self.assertEqual(('SUCCEEDED', 'SQL_SCHEMA_APPLIED'), (done['status'], done['code']))
        self.assertEqual(runtime_steps.MIGRATIONS, done['result']['migrations'])
        self.assertTrue({'databaseEvidenceSha256', 'certificateSha256'} <= set(done['result']))
        self.assertEqual(1, len([c for c in self.ssm.commands if c['Parameters']['Action'] == ['apply-schema']]))

    def test_initialize_admits_only_the_first_writer_chain(self):
        rejected = {
            'INVALID_START_SCOPE': [dict(initial_request('apply_sql_schema'), activeGeneration=1, candidateGeneration=2),
                                    dict(initial_request('apply_sql_schema'), operation='activate_sql_runtime'),
                                    dict(initial_request('provision_sql_tls'), operation='renew_sql_tls'),
                                    dict(request('recover_database'), operation='apply_sql_schema',
                                         input={'instanceId': CANDIDATE, 'volumeId': DATA})],
            'INVALID_RECOVERY_SOURCE': [dict(initial_request('prepare_recovery_volume'), input={
                'targetAzId': 'use1-az1', 'instanceId': CANDIDATE,
                'selectedSource': {'kind': 'S3_BACKUP', 'sourceRef': INIT.source_ref}})],
        }
        for code, values in rejected.items():
            for value in values:
                with self.subTest(code=code, operation=value['operation']):
                    self.assertEqual(code, self.start(value)['code'])
        self.admission = replace(self.admission, origin=ORIGINAL)
        self.assertEqual('INITIALIZATION_AUTHORIZATION_REQUIRED', self.start(initial_request('prepare_sql_instance'))['code'])
        self.admission = replace(self.admission, origin=None, activation=ACTIVATION)
        self.assertEqual('RUNTIME_ACTIVATION_SCOPE_INVALID', self.start(initial_request('prepare_sql_instance'))['code'])
        self.admission = replace(self.admission, activation=None, initialization=replace(INIT, source_ref='other/ref'))
        self.assertEqual('RECOVERY_SOURCE_MISMATCH', self.start(initial_request('prepare_recovery_volume'))['code'])
        self.grant.assert_not_called()
        self.assertEqual([], self.ssm.commands)


class FirstWriterActivationTests(Harness):
    """After A registers generation 1, the runtime login is a MAINTENANCE effect on that writer."""

    def setUp(self):
        self.writer = WriterOrigin('writers/dev/generation-1', CANDIDATE, CANDIDATE_ROOT, DESTINATION, 1,
                                   'us-east-1a', 'use1-az1', '2026-11-27T14:00:00Z', '', 'attempt')
        self.build(BlankVolumeEc2(BINDING),
                   Admission('execution:activation', EXPIRES, BINDING, self.writer, None, None, CONFIG,
                             activation=ACTIVATION))
        self.value = dict(initial_request('apply_sql_schema'), mode='MAINTENANCE', activeGeneration=1,
                          candidateGeneration=1, operation='activate_sql_runtime', attemptId='activation-1',
                          operationId='commission-1.activate_sql_runtime')

    def test_activation_is_one_permitted_effect_and_a_repeat_reads_the_receipt(self):
        self.assertEqual('IN_PROGRESS', self.start(self.value)['status'])
        command = self.ssm.commands[-1]
        binding = receipt(command)
        self.assertEqual({'operation': 'activate-runtime', 'attemptId': 'attempt', 'generation': 1,
                          'runtimeSecret': SECRET, 'volumeId': DESTINATION, 'instanceId': CANDIDATE},
                         {key: binding[key] for key in ('operation', 'attemptId', 'generation', 'runtimeSecret',
                                                        'volumeId', 'instanceId')})
        self.assertNotIn('password', json.dumps(command).lower())
        self.assertEqual(['activate-sql-runtime'], self.actions())
        self.assertEqual(runtime_steps.writer_target(self.writer), self.grant.call_args.args[3])
        self.assertEqual('AWAITING_READBACK', self.poll(self.value)['code'])
        self.host(command, activated(binding))
        done = self.poll(self.value)
        self.assertEqual(('SUCCEEDED', 'SQL_RUNTIME_ACTIVATED'), (done['status'], done['code']))
        self.assertEqual((SECRET, ACTIVATION.evidence_ref, 'ABSENT', STARTED, 1),
                         (done['result']['runtimeSecret'], done['result']['activationRef'], done['result']['migratorLogin'],
                          done['result']['activatedAt'], done['result']['generation']))
        self.assertNotIn('fenceRef', done['result'])
        self.assertEqual(done['result'], self.start(self.value)['result'])
        self.assertEqual(1, len(self.ssm.commands))

    def test_typed_rejection_settles_and_other_failures_stay_unknown(self):
        for code in runtime_steps.ACTIVATION_FAILURES:
            with self.subTest(code=code):
                self.build(BlankVolumeEc2(BINDING), self.admission)
                self.start(self.value)
                self.host(self.ssm.commands[-1], {'status': 'FAILED', 'code': code}, status='Failed')
                self.assertEqual(('FAILED', code), (self.poll(self.value)['status'], self.poll(self.value)['code']))
        self.build(BlankVolumeEc2(BINDING), self.admission)
        self.start(self.value)
        command = self.ssm.commands[-1]
        for payload in ({'status': 'UNKNOWN', 'code': 'SQL_RUNTIME_ACTIVATION_UNKNOWN'},
                        {'status': 'FAILED', 'code': 'SQL_RUNTIME_ACTIVATION_UNKNOWN'}):
            self.host(command, payload, status='Failed')
            self.assertEqual(('UNKNOWN', 'HOST_COMMAND_RESULT_UNKNOWN'),
                             (self.poll(self.value)['status'], self.poll(self.value)['code']))
        binding = receipt(command)
        for changed in (dict(activated(binding), migratorLogin='ENABLED'),
                        dict(activated(binding), runtimeSecretVersionId='c' * 32),
                        dict(activated(binding), generation=2), dict(activated(binding), extra=True)):
            self.host(command, changed)
            self.assertEqual('SSM_HOST_RECEIPT_INVALID', self.poll(self.value)['code'])

    def test_activation_requires_its_own_authorization_and_the_registered_writer(self):
        cases = {
            'RUNTIME_ACTIVATION_AUTHORIZATION_REQUIRED': [
                replace(self.admission, activation=None),
                replace(self.admission, activation=replace(ACTIVATION, runtime_secret=dict(
                    SECRET, secretArn=SECRET['secretArn'].replace('sql-app-password', 'sql-sa-password')))),
                replace(self.admission, activation=replace(ACTIVATION, runtime_secret=dict(SECRET, versionId='x')))],
            'RUNTIME_ACTIVE_WRITER_REQUIRED': [replace(self.admission, origin=replace(self.writer, data_volume_id=DATA)),
                                               replace(self.admission, fence=FENCE)],
        }
        for code, admissions in cases.items():
            for admission in admissions:
                with self.subTest(code=code):
                    self.admission = admission
                    self.assertEqual(code, self.start(self.value)['code'])
        self.admission = replace(self.admission, origin=self.writer, fence=None)
        self.assertEqual('INVALID_START_SCOPE', self.start(dict(self.value, candidateGeneration=2))['code'])
        self.grant.assert_not_called()


class CandidateActivationTests(Harness):
    """A replacement candidate: the source is fenced, and the runtime login is enabled before routing."""

    def setUp(self):
        self.base = Admission('execution:incident', EXPIRES, DEPLOYMENT, ORIGINAL, FENCE, TLS, ORIGINAL_CONFIG,
                              tls_plan=PLAN, probe_secret=PROBE)
        self.build(FakeEc2(), self.base)
        self.value = dict(request('recover_database'), operation='activate_sql_runtime',
                          operationId='incident.attempt.activate_sql_runtime',
                          input={'instanceId': CANDIDATE, 'volumeId': DATA})

    def prepared(self):
        launch = request()
        self.start(launch)
        self.assertEqual('SQL_INSTANCE_PREPARED', self.poll(launch)['code'])
        volume = request('prepare_recovery_volume')
        self.start(volume)
        self.poll(volume)
        self.start(volume)
        self.ssm.complete('Success')
        self.assertEqual('VOLUME_MOUNTED', self.poll(volume)['code'])
        self.tls(dict(request('recover_database'), operation='provision_sql_tls',
                      operationId='incident.attempt.provision_sql_tls', input={'instanceId': CANDIDATE, 'volumeId': DATA}))
        database = request('recover_database')
        self.start(database)
        self.ssm.complete('Success')
        verified = self.poll(database)
        self.assertEqual('SQL_DATABASE_VERIFIED', verified['code'], verified)
        self.admission = replace(self.base, activation=ACTIVATION)
        return verified

    def test_candidate_activation_binds_fence_receipts_and_reconciles_a_lost_acknowledgement(self):
        verified = self.prepared()
        self.ssm.lose = True
        self.assertEqual('UNKNOWN', self.start(self.value)['status'])
        self.ssm.lose = False
        self.assertEqual('AWAITING_READBACK', self.start(self.value)['code'])
        command = self.ssm.commands[-1]
        binding = receipt(command)
        self.assertEqual((5, 'attempt', DATA, CANDIDATE), (binding['generation'], binding['attemptId'],
                                                          binding['volumeId'], binding['instanceId']))
        self.host(command, activated(binding))
        done = self.poll(self.value)
        self.assertEqual(('SUCCEEDED', 'SQL_RUNTIME_ACTIVATED'), (done['status'], done['code']))
        self.assertEqual((FENCE.evidence_ref, verified['result']['evidenceSha256'], hashlib.sha256(b'leaf').hexdigest()),
                         (done['result']['fenceRef'], done['result']['databaseEvidenceSha256'],
                          done['result']['certificateSha256']))
        self.assertEqual(1, sum(action == 'activate-sql-runtime' for action in self.actions()))
        self.assertEqual(1, len([c for c in self.ssm.commands if c['Parameters']['Action'] == ['activate-runtime']]))

    def test_activation_requires_fence_verified_database_and_an_isolated_candidate(self):
        self.admission = replace(self.base, activation=ACTIVATION)
        self.assertEqual('PREREQUISITE_RECEIPT_REQUIRED', self.start(self.value)['code'])
        self.admission = self.base
        self.prepared()
        self.admission = replace(self.base, activation=ACTIVATION, fence=None)
        self.assertEqual('FENCE_REQUIRED', self.start(self.value)['code'])
        self.admission = replace(self.base, activation=ACTIVATION, fence=replace(FENCE, candidate_instance_id=SOURCE))
        self.assertEqual('FENCE_IDENTITY_OR_RETENTION_INVALID', self.start(self.value)['code'])
        self.admission = replace(self.base, activation=ACTIVATION)
        self.ec2.candidate[0]['NetworkInterfaces'][0]['Groups'].append({'GroupId': DEPLOYMENT.service_group_id})
        self.assertEqual('CANDIDATE_NETWORK_NOT_ISOLATED', self.start(self.value)['code'])
        self.assertEqual([], [c for c in self.ssm.commands if c['Parameters']['Action'] == ['activate-runtime']])

    def test_an_activation_record_cannot_change_its_lease_or_mode(self):
        self.prepared()
        self.assertEqual('IN_PROGRESS', self.start(self.value)['status'])
        self.assertEqual('OPERATION_ID_CONFLICT', self.start(dict(self.value, leaseEpoch=9))['code'])
        self.assertEqual('INVALID_START_SCOPE', self.start(dict(self.value, mode='INITIALIZE'))['code'])
        self.assertEqual(1, len([c for c in self.ssm.commands if c['Parameters']['Action'] == ['activate-runtime']]))


class CommandDocumentTests(unittest.TestCase):
    def test_document_admits_only_reviewed_actions_and_the_empty_source(self):
        document = json.loads((ROOT / 'recovery/sql-recovery-volume.ssm.json').read_text())
        self.assertEqual(['prepare-storage', 'recover-database', 'apply-schema', 'activate-runtime', 'start-backups',
                          'pause-backups', 'resume-backups'],
                         document['parameters']['Action']['allowedValues'])
        shell = '\n'.join(document['mainSteps'][0]['inputs']['runCommand'])
        self.assertIn('"EMPTY_DATABASE" and set(s) == {"kind", "operationId", "createResult"}', shell.replace('\\"', '"'))
        subprocess.run(['bash', '-n'], input=shell, text=True, check=True)
        check = next(line for line in document['mainSteps'][0]['inputs']['runCommand'] if 'json.load' in line)
        self.assertIn('prepare-storage || "$SSM_Action" == recover-database', check)


if __name__ == '__main__':
    unittest.main()
