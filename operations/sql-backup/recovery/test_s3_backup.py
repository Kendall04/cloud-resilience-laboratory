import base64
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from test_same_az import (ACCOUNT, CANDIDATE, CANDIDATE_ROOT, DATA, DEPLOYMENT, EXPIRES, KMS, META, NOW, ORIGINAL,
                          PROBE, SOURCE, SOURCE_ROOT, TLS, FakeDynamo, FakeEc2, FakeSsm, poll, request)
from test_sql_backups import BACKUP_KEY, STORE, TEXT_KEY, FakeS3
from recovery_adapter import (Admission, BackupProducer, BackupSelection, DynamoReceipts, RecoveryAdapter,
                              RESTORE_FAILURES, TlsPlan, WriterOrigin)
from sql_backups import WriterLineage
from recovery_aws import AwsRecovery, VOLUME_TOKEN_TAG

DESTINATION = 'vol-' + '6' * 17
STARTED = datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc)
BODY = b'synthetic sql backup'
CONFIG = json.dumps({'Database': 'demodb', 'StagingDirectory': '/var/opt/mssql/backup/v2',
                     'RestoreDirectory': '/var/opt/mssql/backup/v2-restores', 'Bucket': STORE.bucket,
                     'Prefix': STORE.prefix, 'BackupKeyArn': BACKUP_KEY, 'TextKeyArn': TEXT_KEY,
                     'ExpectedEc2RoleName': 'demo-dev-data-sql-ec2-role'})
BINDING = replace(DEPLOYMENT, config_sha256=hashlib.sha256(CONFIG.encode()).hexdigest())
OTHER_AZ = replace(BINDING, subnet_id='subnet-other', availability_zone='us-east-1b', availability_zone_id='use1-az2')


def selection(s3, **changes):
    key, version = s3.publish(STARTED, run='a' * 32, body=BODY)
    value = BackupSelection('sources/dev/backup', key, version, 'backup-aaaaaaaa', hashlib.sha256(BODY).hexdigest(),
                            len(BODY), '2026-11-27T14:00:00Z', ORIGINAL.generation, ORIGINAL.instance_id,
                            ORIGINAL.provisioning_id, ORIGINAL.data_volume_id, '2026-11-27T12:00:00Z')
    return replace(value, **changes)


def backup_request(action, binding=BINDING, source_ref='sources/dev/backup'):
    value = request(action)
    inputs = value['input']
    if 'targetAzId' in inputs:
        inputs['targetAzId'] = binding.availability_zone_id
    if 'selectedSource' in inputs:
        inputs['selectedSource'] = {'kind': 'S3_BACKUP', 'sourceRef': source_ref}
    if 'volumeId' in inputs:
        inputs['volumeId'] = DESTINATION
    return value


class BlankVolumeEc2(FakeEc2):
    def __init__(self, binding):
        super().__init__(binding, DESTINATION)
        self.data_disk = None
        self.volume_visible = True
        self.lose_create = False
        self.create_error = None

    def describe_instances(self, **args):
        # The S3 path never reads the failed writer.
        assert SOURCE not in args['InstanceIds']
        return super().describe_instances(**args)

    def describe_volumes(self, VolumeIds=None, Filters=None):
        assert not VolumeIds or (DATA not in VolumeIds and SOURCE_ROOT not in VolumeIds)
        if Filters:
            assert Filters == [{'Name': 'tag:' + VOLUME_TOKEN_TAG, 'Values': [Filters[0]['Values'][0]]}]
            return {'Volumes': deepcopy([self.data_disk]) if self.data_disk and self.volume_visible else []}
        if VolumeIds == [DESTINATION] and self.data_disk is None:
            return {'Volumes': []}
        return super().describe_volumes(VolumeIds)

    def create_volume(self, **args):
        self.invocations.append(('create_volume', args))
        if self.create_error:
            error = Exception(self.create_error)
            error.response = {'Error': {'Code': self.create_error}, 'ResponseMetadata': {'RequestId': 'aws-test'}}
            raise error
        self.data_disk = {key: args[key] for key in ('VolumeType', 'Encrypted', 'KmsKeyId', 'Size', 'AvailabilityZone')}
        self.data_disk.update(VolumeId=DESTINATION, SnapshotId='', AvailabilityZoneId=self.deployment.availability_zone_id,
                              Attachments=[], CreateTime=datetime.fromtimestamp(NOW, timezone.utc), State='creating',
                              Tags=deepcopy(args['TagSpecifications'][0]['Tags']))
        if self.lose_create:
            raise TimeoutError()
        return {'VolumeId': DESTINATION}


class S3BackupRecoveryTests(unittest.TestCase):
    def setUp(self, binding=BINDING):
        self.clock = NOW
        self.binding = binding
        self.ec2, self.ssm, self.ddb, self.s3 = BlankVolumeEc2(binding), FakeSsm(), FakeDynamo(), FakeS3()
        self.point = selection(self.s3)
        self.admission = Admission('execution:incident', EXPIRES, binding, ORIGINAL, None,
                                   replace(TLS, volume_id=DESTINATION), CONFIG, probe_secret=PROBE, backup=self.point)
        self.grant = Mock(return_value=True)
        sts = SimpleNamespace(meta=META, get_caller_identity=lambda: {'Account': ACCOUNT})
        self.adapter = RecoveryAdapter(AwsRecovery(self.ec2, self.ssm, sts, self.s3),
                                       DynamoReceipts(self.ddb, 'table-arn'), lambda _: self.admission, self.grant,
                                       clock=lambda: self.clock)

    def start(self, action='prepare_recovery_volume'):
        return self.adapter.invoke(backup_request(action, self.binding))

    def poll(self, action='prepare_recovery_volume'):
        return self.adapter.invoke(poll(backup_request(action, self.binding)))

    def launch(self):
        self.assertEqual('IN_PROGRESS', self.start('prepare_sql_instance')['status'])
        self.assertEqual('SQL_INSTANCE_PREPARED', self.poll('prepare_sql_instance')['code'])

    def create(self):
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        self.assertEqual('AWAITING_READBACK', self.poll()['code'])
        self.ec2.data_disk['State'] = 'available'
        created = self.poll()
        self.assertEqual('BACKUP_VOLUME_VERIFIED', created['code'], created)
        return created

    def attach(self):
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        attached = self.poll()
        self.assertEqual('BACKUP_ATTACHMENT_VERIFIED', attached['code'], attached)
        return attached

    def mount(self):
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        self.ssm.complete('Success')
        mounted = self.poll()
        self.assertEqual('VOLUME_MOUNTED', mounted['code'], mounted)
        return mounted

    def ready(self):
        self.launch()
        self.create()
        self.attach()
        self.mount()

    def host_bindings(self):
        return [json.loads(base64.b64decode(args['Parameters']['BindingBase64'][0])) for args in self.ssm.arguments]

    def test_restores_exact_versions_to_a_new_verified_blank_volume(self):
        self.launch()
        created = self.create()
        args = self.ec2.invocations[-1][1]
        self.assertEqual(('us-east-1a', 'gp3', 20, True, KMS),
                         tuple(args[key] for key in ('AvailabilityZone', 'VolumeType', 'Size', 'Encrypted', 'KmsKeyId')))
        self.assertNotIn('SnapshotId', args)
        tags = {item['Key']: item['Value'] for item in args['TagSpecifications'][0]['Tags']}
        self.assertEqual((args['ClientToken'], 'a' * 32, '4', 'sql-data'),
                         (tags[VOLUME_TOKEN_TAG], tags['SqlRecoveryBackupRun'], tags['SqlRecoverySourceGeneration'],
                          tags['Role']))
        self.assertNotIn('SqlSnapshotTarget', tags)
        point = created['result']['recoveryPoint']
        self.assertEqual((self.point.manifest_version, 3600, 'S3_EXACT_VERSIONS_AND_CHECKSUM'),
                         (point['manifestVersion'], point['backupAgeSeconds'], point['admission']))
        self.attach()
        mounted = self.mount()['result']
        self.assertEqual(('S3_BACKUP', 'PENDING'), (mounted['sourceKind'], mounted['sqlIntegrity']))
        self.assertNotIn('volumeInitialization', mounted)
        self.assertEqual('IN_PROGRESS', self.start('recover_database')['status'])
        self.ssm.complete('Success')
        result = self.poll('recover_database')
        self.assertEqual(('SUCCEEDED', 'SQL_DATABASE_VERIFIED'), (result['status'], result['code']), result)
        receipt = result['result']
        self.assertEqual(('CHECKDB_PASSED', 'HOST_SHA256_AND_VERIFYONLY', DESTINATION),
                         (receipt['sqlIntegrity'], receipt['contentVerification'], receipt['volumeId']))
        self.assertEqual(self.point.manifest_version, receipt['recoveryPoint']['manifestVersion'])
        self.assertEqual(result, self.start('recover_database'))
        mount_binding, restore_binding = self.host_bindings()
        self.assertEqual(mount_binding, restore_binding)
        self.assertEqual({'kind': 'S3_BACKUP', 'operationId': args['ClientToken'],
                          'createResult': {'operationId': args['ClientToken'], 'volumeId': DESTINATION,
                                           'snapshotId': '', 'encrypted': True, 'volumeType': 'gp3'},
                          'manifestKey': self.point.manifest_key, 'manifestVersion': self.point.manifest_version},
                         restore_binding['source'])
        restore = self.ssm.arguments[-1]['Parameters']
        self.assertEqual(CONFIG, base64.b64decode(restore['ConfigBase64'][0]).decode())
        self.assertEqual(['launch-sql-candidate', 'create-backup-volume', 'attach-backup-volume',
                          'mount-backup-volume', 'recover-backup-database'],
                         [call.args[2] for call in self.grant.call_args_list])
        self.assertEqual(self.point.manifest_key, self.grant.call_args_list[1].args[3]['manifestKey'])
        self.assertEqual(['run_instances', 'create_volume', 'attach_volume'], [name for name, _ in self.ec2.invocations])
        # The backup bytes are verified by the host; the adapter reads only metadata.
        self.assertNotIn(('get_object', self.point.manifest_key.replace('manifest.json', 'database.bak')),
                         self.s3.calls)
        self.assertEqual({'protected': True}, self.ddb.items['sql-primary'])

    def test_restore_can_target_another_admitted_zone(self):
        self.setUp(OTHER_AZ)
        wrong = backup_request('prepare_sql_instance', OTHER_AZ)
        wrong['input']['targetAzId'] = 'use1-az9'
        self.assertEqual('BACKUP_TARGET_ZONE_INVALID', self.adapter.invoke(wrong)['code'])
        self.setUp(OTHER_AZ)
        self.ready()
        self.assertEqual(('us-east-1b', 'use1-az2'),
                         (self.ec2.invocations[1][1]['AvailabilityZone'], self.ec2.data_disk['AvailabilityZoneId']))

    def test_unavailable_or_changed_point_blocks_creation_without_substitution(self):
        self.admission = replace(self.admission, backup=replace(self.point, sha256='0' * 64))
        self.launch()
        self.assertEqual('BACKUP_POINT_IDENTITY_MISMATCH', self.start()['code'])
        self.setUp()
        self.launch()
        backup = self.point.manifest_key.replace('manifest.json', 'database.bak')
        cases = [(lambda: self.s3.markers.__setitem__(backup, True), 'BACKUP_NOT_CURRENT'),
                 (lambda: self.s3.errors.__setitem__('get_object', 'KMS.DisabledException'), 'BACKUP_KMS_UNAVAILABLE'),
                 (lambda: self.s3.objects.pop(self.point.manifest_key), 'BACKUP_NOT_PUBLISHED')]
        for damage, code in cases:
            with self.subTest(code=code):
                saved = deepcopy((self.s3.objects, self.s3.markers, self.s3.errors))
                damage()
                result = self.start()
                self.assertEqual(('BLOCKED', code), (result['status'], result['code']))
                self.s3.objects, self.s3.markers, self.s3.errors = saved
        # A newer point never replaces the authorized versions.
        self.s3.publish(datetime(2026, 11, 27, 14, 30, tzinfo=timezone.utc), run='b' * 32)
        self.s3.markers[backup] = True
        self.assertEqual('BACKUP_NOT_CURRENT', self.start()['code'])
        self.assertEqual(['run_instances'], [name for name, _ in self.ec2.invocations])

    def test_point_removed_after_mount_blocks_the_restore_command(self):
        self.ready()
        self.s3.markers[self.point.manifest_key] = True
        result = self.start('recover_database')
        self.assertEqual(('BLOCKED', 'BACKUP_NOT_CURRENT'), (result['status'], result['code']))
        self.assertEqual(DESTINATION, result['result']['volumeId'])
        self.assertEqual(1, len(self.ssm.arguments))
        del self.s3.markers[self.point.manifest_key]
        self.clock += 60
        self.assertEqual('IN_PROGRESS', self.start('recover_database')['status'])
        self.assertEqual(2, len(self.ssm.arguments))

    def test_age_and_earlier_generation_require_an_explicit_decision(self):
        stale = replace(self.point, max_age_seconds=3000)
        self.admission = replace(self.admission, backup=stale)
        self.assertEqual('BACKUP_SELECTION_REQUIRES_DECISION', self.start('prepare_sql_instance')['code'])
        earlier = replace(self.point, writer_generation=3, writer_instance_id='i-' + '9' * 17,
                          writer_data_volume_id='vol-' + '9' * 17)
        self.admission = replace(self.admission, backup=earlier)
        self.assertEqual('BACKUP_SELECTION_REQUIRES_DECISION', self.start('prepare_sql_instance')['code'])
        self.admission = replace(self.admission, backup=replace(earlier, writer_generation=4))
        self.assertEqual('BACKUP_WRITER_LINEAGE_MISMATCH', self.start('prepare_sql_instance')['code'])
        self.admission = replace(self.admission, backup=replace(earlier, writer_generation=5, decision_ref='d/1'))
        self.assertEqual('INVALID_BACKUP_SELECTION', self.start('prepare_sql_instance')['code'])
        self.assertEqual([], self.ec2.invocations)
        # With A's decision the exact earlier point is admitted, but only if S3 shows that lineage.
        self.admission = replace(self.admission, backup=replace(earlier, decision_ref='decisions/dev/older-point'))
        self.launch()
        self.assertEqual('BACKUP_WRITER_LINEAGE_MISMATCH', self.start()['code'])
        self.assertEqual(['run_instances'], [name for name, _ in self.ec2.invocations])

    def test_selection_outside_the_writer_window_or_with_another_config_is_blocked(self):
        self.admission = replace(self.admission, backup=replace(self.point, started_at='2026-11-27T11:00:00Z'))
        self.assertEqual('BACKUP_OUTSIDE_WRITER_WINDOW', self.start('prepare_sql_instance')['code'])
        self.admission = replace(self.admission, backup=self.point)
        self.launch()
        self.admission = replace(self.admission, public_backup_config=CONFIG.replace('lab/sql', 'lab/other'))
        self.assertEqual('PUBLIC_SQL_CONFIG_HASH_MISMATCH', self.start()['code'])
        self.assertEqual(['run_instances'], [name for name, _ in self.ec2.invocations])

    def test_typed_host_rejection_is_a_settled_failure_without_redispatch(self):
        for code in ('BACKUP_CONTENT_REJECTED', 'RESTORE_SPACE_INSUFFICIENT'):
            with self.subTest(code=code):
                self.setUp()
                self.ready()
                self.start('recover_database')
                self.ssm.complete('Failed', {'status': 'FAILED', 'code': code})
                result = self.poll('recover_database')
                self.assertEqual(('FAILED', code), (result['status'], result['code']))
                self.assertEqual(('NOT_RESTORED', 'REJECTED'),
                                 (result['result']['sqlIntegrity'], result['result']['contentVerification']))
                self.assertEqual(result, self.start('recover_database'))
                self.assertEqual(2, len(self.ssm.arguments))
        self.assertIn('BACKUP_VERIFYONLY_FAILED', RESTORE_FAILURES)

    def test_interrupted_or_unclassified_restore_stays_unknown_and_is_never_repeated(self):
        self.ready()
        self.start('recover_database')
        for status, receipt in (('TimedOut', None), ('Failed', {'status': 'UNKNOWN', 'code': 'SQL_RESTORE_RESULT_UNKNOWN'}),
                                ('Failed', {'status': 'FAILED', 'code': 'SQL_RESTORE_FAILED'}), ('Failed', 'not json')):
            with self.subTest(status=status, receipt=receipt):
                self.ssm.complete(status, receipt)
                if receipt == 'not json':
                    self.ssm.invocations[self.ssm.commands[-1]['CommandId']]['StandardOutputContent'] = 'not json'
                result = self.poll('recover_database')
                self.assertEqual(('UNKNOWN', 'HOST_COMMAND_RESULT_UNKNOWN'), (result['status'], result['code']))
                self.assertNotIn('result', result)
                self.assertEqual('UNKNOWN', self.start('recover_database')['status'])
        self.assertEqual(2, len(self.ssm.arguments))
        # A later authenticated success receipt can settle the same command.
        self.ssm.complete('Success')
        self.assertEqual('SQL_DATABASE_VERIFIED', self.poll('recover_database')['code'])
        self.assertEqual(2, len(self.ssm.arguments))

    def test_mount_failures_are_not_classified_as_restore_rejections(self):
        self.launch()
        self.create()
        self.attach()
        self.start()
        self.ssm.complete('Failed', {'status': 'FAILED', 'code': 'BACKUP_CONTENT_REJECTED'})
        result = self.poll()
        self.assertEqual(('UNKNOWN', 'HOST_COMMAND_RESULT_UNKNOWN'), (result['status'], result['code']))

    def test_lost_create_acknowledgement_is_reconciled_by_its_token(self):
        self.launch()
        self.ec2.lose_create = True
        self.ec2.volume_visible = False
        self.assertEqual('UNKNOWN', self.start()['status'])
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        self.ec2.volume_visible = True
        self.ec2.data_disk['State'] = 'available'
        self.assertEqual('BACKUP_VOLUME_VERIFIED', self.poll()['code'])
        self.assertEqual(['run_instances', 'create_volume'], [name for name, _ in self.ec2.invocations])

    def test_wrong_volume_identity_or_failed_creation_never_attaches(self):
        self.launch()
        self.start()
        self.ec2.data_disk['State'] = 'available'
        good = deepcopy(self.ec2.data_disk)
        for changed in ({'SnapshotId': 'snap-' + '7' * 17}, {'Size': 21}, {'KmsKeyId': 'other'},
                        {'Tags': good['Tags'] + [{'Key': 'SqlSnapshotTarget', 'Value': 'dev-active-sql-data'}]}):
            with self.subTest(changed=changed):
                self.ec2.data_disk = dict(good, **changed)
                self.assertEqual('UNKNOWN', self.poll()['status'])
        self.ec2.data_disk = dict(good, State='error')
        failed = self.poll()
        self.assertEqual(('FAILED', 'BACKUP_VOLUME_CREATION_ERROR'), (failed['status'], failed['code']))
        self.assertEqual(['run_instances', 'create_volume'], [name for name, _ in self.ec2.invocations])

    def test_capacity_rejection_is_a_settled_failure(self):
        self.launch()
        self.ec2.create_error = 'InsufficientVolumeCapacity'
        result = self.start()
        self.assertEqual(('FAILED', 'CAPACITY_UNAVAILABLE'), (result['status'], result['code']))
        self.assertEqual(self.point.manifest_version, result['result']['recoveryPoint']['manifestVersion'])
        self.assertEqual(result, self.poll())

    def test_restore_requires_the_tls_handoff_and_rechecks_the_selected_lease(self):
        self.ready()
        self.admission = replace(self.admission, tls=None)
        self.assertEqual('TLS_HANDOFF_REQUIRED', self.start('recover_database')['code'])
        self.admission = replace(self.admission, tls=replace(TLS, volume_id=DESTINATION),
                                 lease_expires_at=int(NOW) + 60)
        self.assertEqual('LEASE_DEADLINE_MISMATCH', self.start('recover_database')['code'])
        self.assertEqual(1, len(self.ssm.arguments))

    def test_tls_provisioning_binds_the_restored_volume_mount(self):
        self.ready()
        self.admission = replace(self.admission, tls_plan=TlsPlan(
            'demo-dev-sql-tls', '3', 'f' * 64, f'arn:aws:lambda:us-east-1:{ACCOUNT}:function:demo-dev-sql-tls-issuer:2'))
        self.adapter.tls = Mock()
        tls = dict(backup_request('recover_database'), operation='provision_sql_tls',
                   operationId='incident.attempt.provision_sql_tls',
                   input={'instanceId': CANDIDATE, 'volumeId': DESTINATION})
        self.assertEqual('IN_PROGRESS', self.adapter.invoke(tls)['status'])
        scope = json.loads(base64.b64decode(self.ssm.arguments[-1]['Parameters']['BindingBase64'][0]))
        self.assertEqual((DESTINATION, 5), (scope['volumeId'], scope['generation']))
        self.assertEqual(DESTINATION, self.grant.call_args_list[-1].args[3]['dataVolumeId'])

    def test_source_kind_cannot_change_within_an_attempt(self):
        self.launch()
        self.create()
        mixed = backup_request('prepare_recovery_volume')
        mixed['input']['selectedSource'] = {'kind': 'EBS_SNAPSHOT', 'sourceRef': 'sources/dev/backup'}
        self.assertEqual('OPERATION_ID_CONFLICT', self.adapter.invoke(mixed)['code'])
        self.admission = replace(self.admission, backup=replace(self.point, source_ref='sources/dev/other'))
        self.assertEqual('RECOVERY_SOURCE_MISMATCH', self.start()['code'])
        self.admission = replace(self.admission, backup=replace(self.point, decision_ref='decisions/dev/late'))
        self.assertEqual('AUTHORIZATION_CHANGED', self.start()['code'])
        self.assertEqual(['run_instances', 'create_volume'], [name for name, _ in self.ec2.invocations])


ACTIVE = WriterOrigin('writers/dev/5', CANDIDATE, CANDIDATE_ROOT, DESTINATION, 5, 'us-east-1a', 'use1-az1',
                      '2026-11-27T14:10:00Z', '', 'attempt')
PROMOTED = BackupProducer('evidence/dev/promotion-5', '2026-11-27T14:45:00Z')
LINEAGE = WriterLineage(5, CANDIDATE, 'attempt', DESTINATION, datetime(2026, 11, 27, 14, 45, tzinfo=timezone.utc))


def producer_request(**changes):
    value = dict(request('recover_database'), mode='MAINTENANCE', activeGeneration=5, candidateGeneration=5,
                 operation='start_sql_backups', operationId='maintenance.attempt.start_sql_backups',
                 input={'instanceId': CANDIDATE, 'volumeId': DESTINATION})
    value.update(changes)
    return value


class BackupProducerTests(unittest.TestCase):
    def setUp(self):
        self.clock = NOW
        self.ec2, self.ssm, self.ddb, self.s3 = FakeEc2(BINDING), FakeSsm(), FakeDynamo(), FakeS3()
        self.admission = Admission('execution:maintenance', EXPIRES, BINDING, ACTIVE, None, None, CONFIG,
                                   producer=PROMOTED)
        self.grant = Mock(return_value=True)
        sts = SimpleNamespace(meta=META, get_caller_identity=lambda: {'Account': ACCOUNT})
        self.adapter = RecoveryAdapter(AwsRecovery(self.ec2, self.ssm, sts, self.s3),
                                       DynamoReceipts(self.ddb, 'table-arn'), lambda _: self.admission, self.grant,
                                       clock=lambda: self.clock)

    def start(self, **changes):
        return self.adapter.invoke(producer_request(**changes))

    def host_reply(self, **receipt):
        value = {'status': 'BACKUPS_STARTED', 'instanceId': CANDIDATE, 'volumeId': DESTINATION, 'generation': 5,
                 'producer': 'ENABLED', **receipt}
        self.ssm.complete('Success', value)

    def test_first_backup_is_confirmed_in_s3_for_the_active_lineage(self):
        started = self.start()
        self.assertEqual(('IN_PROGRESS', 'AWAITING_READBACK'), (started['status'], started['code']))
        host = json.loads(base64.b64decode(self.ssm.arguments[-1]['Parameters']['BindingBase64'][0]))
        self.assertEqual({'Generation': 5, 'InstanceId': CANDIDATE, 'ProvisioningId': 'attempt',
                          'DataVolumeId': DESTINATION, 'ActivatedUtc': '2026-11-27T14:45:00Z'}, host['writer'])
        self.assertEqual(['start-backups'], self.ssm.arguments[-1]['Parameters']['Action'])
        self.assertEqual(['-'], self.ssm.arguments[-1]['Parameters']['ConfigBase64'])
        self.assertEqual('IN_PROGRESS', self.adapter.invoke(poll(producer_request()))['status'])
        key, version = self.s3.publish(datetime(2026, 11, 27, 14, 50, tzinfo=timezone.utc), writer=LINEAGE)
        self.host_reply(firstRun='REMOTE_VERIFIED', manifestKey=key, manifestVersion=version)
        result = self.adapter.invoke(poll(producer_request()))
        self.assertEqual(('SUCCEEDED', 'FIRST_BACKUP_VERIFIED'), (result['status'], result['code']), result)
        self.assertEqual(('ENABLED', 'REMOTE_VERIFIED', version, 600),
                         (result['result']['producer'], result['result']['firstRun'],
                          result['result']['recoveryPoint']['manifestVersion'],
                          result['result']['recoveryPoint']['backupAgeSeconds']))
        self.assertEqual(['start-sql-backups'], [call.args[2] for call in self.grant.call_args_list])
        self.assertEqual(DESTINATION, self.grant.call_args.args[3]['dataVolumeId'])
        self.assertEqual(result, self.start())
        self.assertEqual(1, len(self.ssm.arguments))

    def test_failed_first_run_is_settled_and_distinct_from_the_enabled_producer(self):
        self.start()
        self.host_reply(firstRun='FAILED', firstRunCode='DATABASE_OUTSIDE_LAB_BOUND')
        result = self.adapter.invoke(poll(producer_request()))
        self.assertEqual(('FAILED', 'FIRST_BACKUP_FAILED'), (result['status'], result['code']))
        self.assertEqual(('ENABLED', 'FAILED', 'DATABASE_OUTSIDE_LAB_BOUND'),
                         (result['result']['producer'], result['result']['firstRun'], result['result']['firstRunCode']))
        self.assertNotIn('recoveryPoint', result['result'])

    def test_a_host_claim_without_the_matching_s3_point_is_not_success(self):
        self.start()
        key, version = self.s3.publish(datetime(2026, 11, 27, 14, 50, tzinfo=timezone.utc))
        self.host_reply(firstRun='REMOTE_VERIFIED', manifestKey=key, manifestVersion=version)
        result = self.adapter.invoke(poll(producer_request()))
        self.assertEqual(('UNKNOWN', 'BACKUP_WRITER_LINEAGE_MISMATCH'), (result['status'], result['code']))
        self.host_reply(firstRun='REMOTE_VERIFIED', manifestKey=key)
        self.assertEqual('SSM_HOST_RECEIPT_INVALID', self.adapter.invoke(poll(producer_request()))['code'])
        self.clock += 1000
        self.ssm.complete('TimedOut', {})
        self.assertEqual(('UNKNOWN', 'HOST_COMMAND_RESULT_UNKNOWN'),
                         tuple(self.adapter.invoke(poll(producer_request()))[key] for key in ('status', 'code')))
        self.assertEqual(1, len(self.ssm.arguments))

    def test_only_the_confirmed_active_writer_can_start_the_producer(self):
        self.admission = replace(self.admission, producer=None)
        self.assertEqual('ACTIVE_WRITER_REQUIRED', self.start()['code'])
        self.admission = replace(self.admission, producer=replace(PROMOTED, activated_at='2026-11-27T15:30:00Z'))
        self.assertEqual('ACTIVE_WRITER_REQUIRED', self.start()['code'])
        self.admission = replace(self.admission, producer=PROMOTED)
        wrong = producer_request(input={'instanceId': 'i-' + '9' * 17, 'volumeId': DESTINATION})
        self.assertEqual('ACTIVE_WRITER_REQUIRED', self.adapter.invoke(wrong)['code'])
        self.assertEqual('INVALID_START_SCOPE', self.start(mode='RECOVER')['code'])
        self.assertEqual('INVALID_START_SCOPE', self.start(candidateGeneration=6)['code'])
        self.admission = replace(self.admission, public_backup_config=CONFIG.replace('lab/sql', 'lab/x'))
        self.assertEqual('PUBLIC_SQL_CONFIG_HASH_MISMATCH', self.start()['code'])
        self.assertEqual([], self.ssm.arguments)
        self.grant.assert_not_called()

    def test_recovery_operations_refuse_producer_scope(self):
        recovery = Admission('execution:incident', EXPIRES, BINDING, ORIGINAL, None, None, CONFIG, producer=PROMOTED)
        self.adapter.admit = lambda _: recovery
        self.assertEqual('BACKUP_PRODUCER_SCOPE_INVALID', self.adapter.invoke(request())['code'])


if __name__ == '__main__':
    unittest.main()
