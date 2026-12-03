import base64
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from test_same_az import (ACCOUNT, CANDIDATE, CONFIG, DATA, DEPLOYMENT, EXPIRES, KMS, META, NOW, ORIGINAL,
                          PROBE, SOURCE, SOURCE_ROOT, TLS, FakeDynamo, FakeEc2, FakeSsm, poll, request, tag_list)
from ebs_snapshots import MARKER_TAG, MARKER_VALUE, POLICY_TAG, SCHEDULE_NAME, SCHEDULE_TAG, SOURCE_TAGS, active_volume_tags
from recovery_adapter import Admission, DynamoReceipts, RecoveryAdapter, SnapshotSelection
from recovery_aws import AwsRecovery, VOLUME_TOKEN_TAG

POLICY_ID = 'policy-' + 'a' * 17
SNAPSHOT_ID = 'snap-' + '5' * 17
DESTINATION_VOLUME = 'vol-' + '4' * 17
CROSS = replace(DEPLOYMENT, subnet_id='subnet-other', availability_zone='us-east-1b',
                availability_zone_id='use1-az2', snapshot_policy_id=POLICY_ID, snapshot_max_age_seconds=3605)
POINT = SnapshotSelection('sources/dev/point', SNAPSHOT_ID, '2026-11-27T14:00:00Z', 20, '2026-11-27T12:00:00Z')


def cross_request(action):
    value = request(action)
    inputs = value['input']
    if 'targetAzId' in inputs:
        inputs['targetAzId'] = CROSS.availability_zone_id
    if 'selectedSource' in inputs:
        inputs['selectedSource'] = {'kind': 'EBS_SNAPSHOT', 'sourceRef': POINT.source_ref}
    if 'volumeId' in inputs:
        inputs['volumeId'] = DESTINATION_VOLUME
    return value


class AwsError(Exception):
    def __init__(self, code):
        self.response = {'Error': {'Code': code}, 'ResponseMetadata': {'RequestId': 'aws-test-request'}}


class SnapshotEc2(FakeEc2):
    def __init__(self):
        super().__init__(CROSS, DESTINATION_VOLUME)
        self.data_disk = None
        snapshot_tags = {**SOURCE_TAGS, **active_volume_tags(ORIGINAL.generation), POLICY_TAG: POLICY_ID,
                         MARKER_TAG: MARKER_VALUE, SCHEDULE_TAG: SCHEDULE_NAME}
        self.snapshot = {'SnapshotId': SNAPSHOT_ID, 'OwnerId': ACCOUNT, 'VolumeId': DATA,
                         'State': 'completed', 'StorageTier': 'standard', 'VolumeSize': 20,
                         'StartTime': datetime.fromisoformat(POINT.started_at), 'Encrypted': True, 'KmsKeyId': KMS,
                         'Tags': tag_list(**snapshot_tags)}
        self.snapshot_reads = 0
        self.volume_visible = True
        self.second_volume = None
        self.fsr = []
        self.create_error = None
        self.lose_create = False
        self.progress = 25

    def describe_instances(self, **args):
        assert 'InstanceIds' in args and SOURCE not in args['InstanceIds']
        return super().describe_instances(**args)

    def describe_snapshots(self, **args):
        assert args == {'OwnerIds': [ACCOUNT], 'SnapshotIds': [SNAPSHOT_ID]}
        self.snapshot_reads += 1
        if self.snapshot is None:
            raise AwsError('InvalidSnapshot.NotFound')
        return {'Snapshots': [deepcopy(self.snapshot)]}

    def describe_fast_snapshot_restores(self, **args):
        assert args['Filters'] == [{'Name': 'snapshot-id', 'Values': [SNAPSHOT_ID]},
                                   {'Name': 'availability-zone', 'Values': ['us-east-1b']}]
        return {'FastSnapshotRestores': self.fsr}

    def describe_volumes(self, VolumeIds=None, Filters=None):
        assert not VolumeIds or DATA not in VolumeIds and SOURCE_ROOT not in VolumeIds
        if Filters:
            assert len(Filters) == 1 and Filters[0]['Name'] == 'tag:' + VOLUME_TOKEN_TAG
            if self.data_disk is None or not self.volume_visible:
                return {'Volumes': []}
            disks = [self.data_disk]
            if self.second_volume:
                disks.append(self.second_volume)
            return {'Volumes': deepcopy(disks)}
        if VolumeIds == [DESTINATION_VOLUME] and self.data_disk is None:
            return {'Volumes': []}
        return super().describe_volumes(VolumeIds)

    def create_volume(self, **args):
        self.invocations.append(('create_volume', args))
        if self.create_error is not None:
            raise AwsError(self.create_error)
        self.data_disk = {key: args[key] for key in ('SnapshotId', 'VolumeType', 'Encrypted', 'KmsKeyId', 'Size',
                                                   'AvailabilityZone')}
        self.data_disk.update(VolumeId=DESTINATION_VOLUME, AvailabilityZoneId=CROSS.availability_zone_id,
                              Attachments=[], CreateTime=datetime.fromtimestamp(NOW, timezone.utc),
                              State='creating', Tags=deepcopy(args['TagSpecifications'][0]['Tags']))
        if self.lose_create:
            raise TimeoutError()
        return {'VolumeId': DESTINATION_VOLUME}

    def describe_volume_status(self, VolumeIds):
        assert VolumeIds == [DESTINATION_VOLUME]
        if self.progress is None:
            raise AwsError('UnauthorizedOperation')
        return {'VolumeStatuses': [{'VolumeId': DESTINATION_VOLUME, 'AvailabilityZoneId': CROSS.availability_zone_id,
            'InitializationStatusDetails': {'InitializationType': 'default', 'Progress': self.progress}}]}


class CrossAzTests(unittest.TestCase):
    def setUp(self):
        self.clock = NOW
        self.ec2, self.ssm, self.ddb = SnapshotEc2(), FakeSsm(), FakeDynamo()
        self.admission = Admission('execution:incident', EXPIRES, CROSS, ORIGINAL, None,
                                   replace(TLS, volume_id=DESTINATION_VOLUME), CONFIG, POINT, probe_secret=PROBE)
        self.grant = Mock(return_value=True)
        sts = SimpleNamespace(meta=META, get_caller_identity=lambda: {'Account': ACCOUNT})
        self.adapter = RecoveryAdapter(AwsRecovery(self.ec2, self.ssm, sts), DynamoReceipts(self.ddb, 'table-arn'),
                                       lambda _: self.admission, self.grant, clock=lambda: self.clock)

    def start(self, action='prepare_recovery_volume'):
        return self.adapter.invoke(cross_request(action))

    def poll(self, action='prepare_recovery_volume'):
        return self.adapter.invoke(poll(cross_request(action)))

    def launch(self):
        self.assertEqual('IN_PROGRESS', self.start('prepare_sql_instance')['status'])
        result = self.poll('prepare_sql_instance')
        self.assertEqual('SQL_INSTANCE_PREPARED', result['code'], result)
        self.assertEqual(CROSS.availability_zone_id, result['result']['availabilityZoneId'])

    def create(self):
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        self.assertEqual('AWAITING_READBACK', self.poll()['code'])
        self.ec2.data_disk['State'] = 'available'
        verified = self.poll()
        self.assertEqual('SNAPSHOT_VOLUME_VERIFIED', verified['code'], verified)
        return verified

    def attach(self):
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        verified = self.poll()
        self.assertEqual('SNAPSHOT_ATTACHMENT_VERIFIED', verified['code'], verified)
        return verified

    def mount(self):
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        self.ssm.complete('Success')
        mounted = self.poll()
        self.assertEqual('VOLUME_MOUNTED', mounted['code'], mounted)
        return mounted

    def test_complete_shared_flow_with_source_unreachable_and_standard_initialization(self):
        self.launch()
        created = self.create()
        self.assertEqual(created['result'], self.poll()['result'])
        self.assertEqual('attach-snapshot-volume', created['result']['nextEffect'])
        api_args = self.ec2.invocations[-1][1]
        self.assertEqual(('us-east-1b', SNAPSHOT_ID, 'gp3', 20, True, KMS),
                         tuple(api_args[k] for k in ('AvailabilityZone', 'SnapshotId', 'VolumeType', 'Size',
                                                     'Encrypted', 'KmsKeyId')))
        self.assertEqual(64, len(api_args['ClientToken']))
        self.assertNotIn('VolumeInitializationRate', api_args)
        tags = {item['Key']: item['Value'] for item in api_args['TagSpecifications'][0]['Tags']}
        self.assertEqual(api_args['ClientToken'], tags[VOLUME_TOKEN_TAG])
        self.assertEqual(DATA, tags['SqlRecoverySourceVolume'])
        self.assertEqual('4', tags['SqlRecoverySourceGeneration'])
        self.assertNotIn('SqlSnapshotTarget', tags)
        self.assertNotIn('SqlWriterGeneration', tags)
        self.assertEqual(1, self.ec2.snapshot_reads)
        attached = self.attach()
        self.assertEqual(attached['result'], self.poll()['result'])
        self.assertEqual([], self.ssm.arguments)
        self.assertEqual(2, self.ec2.snapshot_reads)

        # An attached copy stays usable after routine expiration of its source snapshot.
        self.ec2.snapshot = None
        mounted = self.mount()['result']
        self.assertEqual('PENDING', mounted['sqlIntegrity'])
        self.assertEqual(25, mounted['volumeInitialization']['progressPercent'])
        self.ec2.progress = None
        self.assertEqual('IN_PROGRESS', self.start('recover_database')['status'])
        self.ssm.complete('Success')
        self.ssm.invocations[self.ssm.commands[-1]['CommandId']].update(
            ExecutionStartDateTime='2026-11-27T15:00:02Z', ExecutionEndDateTime='2026-11-27T15:00:04Z')
        result = self.poll('recover_database')
        self.assertEqual('SQL_DATABASE_VERIFIED', result['code'], result)
        receipt = result['result']
        self.assertEqual('CHECKDB_PASSED', receipt['sqlIntegrity'])
        self.assertEqual('completed', receipt['recoveryPoint']['snapshotState'])
        self.assertEqual(3600, receipt['recoveryPoint']['snapshotAgeSeconds'])
        self.assertEqual('EBS_CRASH_CONSISTENT', receipt['recoveryPoint']['consistency'])
        self.assertEqual('STANDARD', receipt['volumeInitialization']['mode'])
        self.assertIsNone(receipt['volumeInitialization']['progressPercent'])
        self.assertEqual('2026-11-27T15:00:04Z', receipt['ssmEndedAt'])
        self.assertEqual(api_args['ClientToken'], receipt['volumeProvisioningId'])
        self.assertEqual(set(receipt['volumeTiming']), {'createDispatchedAt', 'createdAt', 'availableObservedAt',
                                                        'attachDispatchedAt', 'attachedObservedAt'})
        self.assertEqual(2, self.ec2.snapshot_reads)
        for args in self.ssm.arguments:
            host = json.loads(base64.b64decode(args['Parameters']['BindingBase64'][0]))
            self.assertEqual({'kind': 'EBS_SNAPSHOT'}, host['source'])
            self.assertEqual(DESTINATION_VOLUME, host['volumeId'])
        self.assertEqual(['launch-sql-candidate', 'create-snapshot-volume', 'attach-snapshot-volume',
                          'mount-snapshot-volume', 'recover-snapshot-database'],
                         [call.args[2] for call in self.grant.call_args_list])

    def test_lost_create_acknowledgement_delayed_inventory_and_attach_acknowledgement(self):
        self.launch()
        self.ec2.lose_create = True
        self.ec2.volume_visible = False
        self.assertEqual('UNKNOWN', self.start()['status'])
        self.assertEqual('IN_PROGRESS', self.start()['status'])
        self.ec2.volume_visible = True
        self.assertEqual('IN_PROGRESS', self.poll()['status'])
        self.ec2.data_disk['State'] = 'available'
        self.assertEqual('SNAPSHOT_VOLUME_VERIFIED', self.poll()['code'])
        self.ec2.lose_attach = True
        self.assertEqual('UNKNOWN', self.start()['status'])
        self.assertEqual('SNAPSHOT_ATTACHMENT_VERIFIED', self.poll()['code'])
        self.mount()
        self.assertEqual(['run_instances', 'create_volume', 'attach_volume'],
                         [name for name, _ in self.ec2.invocations])

    def test_lost_launch_uses_destination_eni_during_source_az_outage(self):
        self.ec2.lose_launch = True
        self.ec2.candidate_available = False
        self.assertEqual('UNKNOWN', self.start('prepare_sql_instance')['status'])
        self.assertEqual('IN_PROGRESS', self.poll('prepare_sql_instance')['status'])
        self.ec2.candidate_available = True
        self.assertEqual('SQL_INSTANCE_PREPARED', self.poll('prepare_sql_instance')['code'])
        self.assertEqual(['run_instances'], [name for name, _ in self.ec2.invocations])

    def test_lost_create_ack_with_snapshot_expired_still_records_candidate_volume(self):
        self.launch()
        self.ec2.lose_create = True
        self.assertEqual('UNKNOWN', self.start()['status'])
        self.ec2.data_disk['State'] = 'available'
        self.ec2.snapshot = None
        self.assertEqual('SNAPSHOT_VOLUME_VERIFIED', self.poll()['code'])
        result = self.start()
        self.assertEqual(('BLOCKED', 'SNAPSHOT_NOT_AVAILABLE'),
                         (result['status'], result['code']))
        self.assertEqual(DESTINATION_VOLUME, result['result']['volumeId'])
        self.assertEqual(['run_instances', 'create_volume'], [name for name, _ in self.ec2.invocations])

    def test_snapshot_freshness_rechecked_again_before_attachment(self):
        self.launch()
        self.create()
        self.clock += 6
        self.assertEqual('SNAPSHOT_TOO_OLD', self.start()['code'])
        self.assertEqual([], self.ssm.arguments)
        self.assertEqual(2, len(self.ec2.invocations))

    def test_create_rejects_wrong_snapshot_identity_availability_key_and_generation(self):
        self.launch()
        good = deepcopy(self.ec2.snapshot)
        failures = [({'State': 'pending'}, 'SNAPSHOT_NOT_READY'),
                    ({'VolumeId': SOURCE_ROOT}, 'FOREIGN_SNAPSHOT_VOLUME'),
                    ({'KmsKeyId': 'foreign'}, 'SNAPSHOT_ENCRYPTION_MISMATCH'),
                    ({'VolumeSize': 21}, 'SNAPSHOT_POINT_IDENTITY_MISMATCH'),
                    ({'Tags': [dict(tag, Value='3') if tag['Key'] == 'SqlWriterGeneration' else tag
                               for tag in good['Tags']]}, 'FOREIGN_SNAPSHOT_GENERATION')]
        for changes, code in failures:
            with self.subTest(code=code):
                self.ec2.snapshot = dict(good, **changes)
                self.assertEqual(code, self.start()['code'])
        self.assertEqual(['run_instances'], [name for name, _ in self.ec2.invocations])

    def test_fsr_enabled_is_blocked_before_create(self):
        self.launch()
        self.ec2.fsr = [{'SnapshotId': SNAPSHOT_ID, 'AvailabilityZone': 'us-east-1b', 'State': 'enabled'}]
        self.assertEqual('STANDARD_VOLUME_INITIALIZATION_REQUIRED', self.start()['code'])
        self.assertEqual(1, len(self.ec2.invocations))

    def test_terminal_capacity_or_kms_rejection_is_repeatable(self):
        for error, expected in (('InsufficientVolumeCapacity', 'CAPACITY_UNAVAILABLE'),
                                ('Client.InvalidKMSKey.InvalidState', 'VOLUME_KMS_UNAVAILABLE'),
                                ('UnauthorizedOperation', 'VOLUME_CREATION_UNAUTHORIZED')):
            with self.subTest(error=error):
                self.setUp()
                self.launch()
                self.ec2.create_error = error
                result = self.start()
                self.assertEqual(('FAILED', expected), (result['status'], result['code']))
                self.assertEqual('aws-test-request', result['result']['awsRequestId'])
                self.assertEqual(result, self.poll())
                self.assertEqual(result, self.start())
                self.assertEqual(2, len(self.ec2.invocations))

    def test_async_ebs_error_retains_volume_identity_for_coordinator(self):
        self.launch()
        self.start()
        self.ec2.data_disk['State'] = 'error'
        result = self.poll()
        self.assertEqual(('FAILED', 'SNAPSHOT_VOLUME_CREATION_ERROR'), (result['status'], result['code']))
        self.assertEqual(DESTINATION_VOLUME, result['result']['volumeId'])
        self.assertEqual(result, self.start())
        self.assertEqual(2, len(self.ec2.invocations))

    def test_duplicate_or_mismatched_volumes_never_attach(self):
        self.launch()
        self.start()
        self.ec2.data_disk['State'] = 'available'
        self.ec2.second_volume = dict(self.ec2.data_disk, VolumeId='vol-' + 'f'*17)
        self.assertEqual('UNKNOWN', self.poll()['status'])
        self.ec2.second_volume = None
        good = deepcopy(self.ec2.data_disk)
        for changed in ({'VolumeId': SOURCE_ROOT}, {'AvailabilityZone': 'us-east-1a'},
                        {'SnapshotId': 'snap-' + 'd'*17}, {'FastRestored': True}, {'Size': 25},
                        {'VolumeInitializationRate': 100}):
            with self.subTest(changed=changed):
                self.ec2.data_disk = dict(good, **changed)
                self.assertEqual('UNKNOWN', self.poll()['status'])
        self.assertEqual(2, len(self.ec2.invocations))

    def test_isolated_volume_creation_requires_a_settled_permission(self):
        self.launch()
        self.grant.return_value = False
        self.assertEqual('AUTHORITY_DISPATCH_DENIED', self.start()['code'])
        self.assertEqual('EFFECT_REQUIRES_START', self.poll()['code'])
        self.grant.return_value = True
        self.create()
        self.grant.return_value = False
        self.assertEqual('AUTHORITY_DISPATCH_DENIED', self.start()['code'])
        self.assertEqual('SNAPSHOT_VOLUME_VERIFIED', self.poll()['code'])
        self.assertEqual(2, len(self.ec2.invocations))

    def test_interrupted_sql_never_claims_integrity_or_reissues_command(self):
        self.launch()
        self.create()
        self.attach()
        self.mount()
        self.assertEqual('IN_PROGRESS', self.start('recover_database')['status'])
        self.ssm.complete('TimedOut')
        result = self.poll('recover_database')
        self.assertEqual('UNKNOWN', result['status'])
        self.assertNotIn('result', result)
        self.assertEqual('UNKNOWN', self.start('recover_database')['status'])
        self.assertEqual(2, len(self.ssm.arguments))


if __name__ == '__main__':
    unittest.main()
