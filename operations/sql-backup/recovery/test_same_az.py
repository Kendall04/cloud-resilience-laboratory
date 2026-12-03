import base64
from copy import deepcopy
from dataclasses import replace
from datetime import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'storage'), str(ROOT / 'recovery')]

from recovery_adapter import Admission, Deployment, DynamoReceipts, Fence, RecoveryAdapter, TlsHandoff, WriterOrigin, request_key
from recovery_aws import AwsRecovery, COMMAND_STEP, DATA_DEVICE, LAUNCH_TOKEN_TAG

SOURCE = 'i-' + '1' * 17
CANDIDATE = 'i-' + '2' * 17
SOURCE_ROOT = 'vol-' + '1' * 17
CANDIDATE_ROOT = 'vol-' + '2' * 17
DATA = 'vol-' + '3' * 17
ACCOUNT = '341936017254'
KMS = f'arn:aws:kms:us-east-1:{ACCOUNT}:key/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
NOW = datetime.fromisoformat('2026-11-27T15:00:00+00:00').timestamp()
EXPIRES = int(NOW) + 900
DEADLINE = '2026-11-27T15:13:00Z'
CREATED = '2026-11-26T00:00:00Z'
CONFIG = json.dumps({'Database': 'demodb', 'StagingDirectory': '/var/opt/mssql/backup/v2',
                     'RestoreDirectory': '/var/opt/mssql/backup/v2-restores', 'Bucket': 'sql-fixture',
                     'Prefix': 'lab/sql', 'BackupKeyArn': KMS, 'TextKeyArn': KMS,
                     'ExpectedEc2RoleName': 'demo-dev-data-sql-ec2-role'})
DEPLOYMENT = Deployment(ACCOUNT, 'us-east-1', 'vpc-fixture', 'subnet-fixture', 'us-east-1a', 'use1-az1',
                        'sg-isolated', 'sg-runtime', 'lt-987', '5', 'ami-' + '3' * 17, 'a' * 64, '16.0.4236.2',
                        f'arn:aws:iam::{ACCOUNT}:instance-profile/demo-dev-data-sql-ec2-profile', '/dev/sda1',
                        KMS, 'b' * 64, hashlib.sha256(CONFIG.encode()).hexdigest(), 'c' * 64,
                        'demo-dev-sql-recovery-volume', '3', 'd' * 64)
ORIGINAL = WriterOrigin('sources/dev/original', SOURCE, SOURCE_ROOT, DATA, 4, 'us-east-1a', 'use1-az1', CREATED, '',
                        'bootstrap-original')
FENCE = Fence('evidence/dev/fence', ACCOUNT, 'us-east-1', 'incident', 'attempt', 8, SOURCE, SOURCE_ROOT, DATA,
              CANDIDATE, 4, False, True, '2026-11-27T14:58:00Z', '2026-11-27T14:59:00Z')
TLS = TlsHandoff('evidence/dev/tls', CANDIDATE, DATA, DEPLOYMENT.ca_der_sha256)
PROBE = {'secretArn': f'arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:demo/dev/db/sql-health-probe-AbCd12',
         'versionId': 'a'*32}
META = SimpleNamespace(region_name='us-east-1', config=SimpleNamespace(retries={'total_max_attempts': 1}))
COMMAND_ID = 'c0000000-0000-4000-8000-000000000001'
CANDIDATE_ENI = 'eni-' + '2' * 17


def request(action='prepare_sql_instance'):
    inputs = {'targetAzId': DEPLOYMENT.availability_zone_id}
    if action != 'prepare_sql_instance':
        inputs.update(instanceId=CANDIDATE, selectedSource={'kind': 'ORIGINAL_VOLUME', 'sourceRef': ORIGINAL.source_ref})
    if action == 'recover_database':
        inputs.pop('targetAzId')
        inputs['volumeId'] = DATA
    return {'schemaVersion': 1, 'command': 'START', 'environment': 'dev', 'incidentId': 'incident',
            'attemptId': 'attempt', 'operationId': 'incident.attempt.' + action, 'activeGeneration': 4,
            'candidateGeneration': 5, 'leaseEpoch': 8, 'mode': 'RECOVER', 'operation': action,
            'bindingRef': 'binding/dev/5', 'authorizationRef': 'authorization/dev/' + action,
            'deadlineAt': DEADLINE, 'input': inputs}


def poll(value):
    return {key: 'POLL' if key == 'command' else value[key] for key in
            ('schemaVersion', 'command', 'environment', 'incidentId', 'attemptId', 'operationId',
             'leaseEpoch', 'operation')}


def tag_list(**pairs):
    return [{'Key': key, 'Value': value} for key, value in pairs.items()]


class FakeDynamo:
    def __init__(self):
        self.items = {'sql-primary': {'protected': True}, 'sql-incident#incident': {'untouched': True}}
        self.lose_revision = None

    def get_item(self, **args):
        assert args['ConsistentRead']
        key = args['Key']['writer_key']['S']
        assert key.startswith('sql-operation#')
        return {'Item': deepcopy(self.items[key])} if key in self.items else {}

    def put_item(self, **args):
        item = args['Item']
        key = item['writer_key']['S']
        assert key.startswith('sql-operation#')
        if 'ExpressionAttributeValues' in args:
            assert self.items[key]['revision'] == args['ExpressionAttributeValues'][':previous']
        else:
            assert args['ConditionExpression'] == 'attribute_not_exists(writer_key)' and key not in self.items
        self.items[key] = deepcopy(item)
        if item['revision']['N'] == str(self.lose_revision):
            raise TimeoutError()


class FakeEc2:
    meta = META

    def __init__(self, deployment=DEPLOYMENT, volume_id=DATA):
        self.deployment = deployment
        self.volume_id = volume_id
        self.source_state = 'terminated'
        self.candidate = None
        self.lose_launch = False
        self.lose_attach = False
        self.candidate_available = True
        self.management_ingress = []
        self.template_user_data = None
        self.invocations = []
        self.data_disk = {'VolumeId': DATA, 'State': 'available', 'VolumeType': 'gp3', 'Encrypted': True,
                          'MultiAttachEnabled': False, 'KmsKeyId': KMS, 'AvailabilityZone': 'us-east-1a',
                          'AvailabilityZoneId': 'use1-az1', 'SnapshotId': '', 'Attachments': [],
                          'CreateTime': datetime.fromisoformat(CREATED.replace('Z', '+00:00')),
                          'Tags': tag_list(Environment='dev', Project='demo', Role='sql-data', SqlWriterGeneration='4')}

    def describe_security_groups(self, **args):
        assert args['GroupIds'] == [self.deployment.management_group_id]
        return {'SecurityGroups': [{'GroupId': self.deployment.management_group_id, 'OwnerId': ACCOUNT,
                                   'VpcId': self.deployment.vpc_id, 'IpPermissions': self.management_ingress}]}

    def describe_subnets(self, **args):
        binding = self.deployment
        assert args['SubnetIds'] == [binding.subnet_id]
        return {'Subnets': [{'SubnetId': binding.subnet_id, 'OwnerId': ACCOUNT, 'VpcId': binding.vpc_id,
                             'State': 'available', 'AvailabilityZone': binding.availability_zone,
                             'AvailabilityZoneId': binding.availability_zone_id, 'MapPublicIpOnLaunch': False}]}

    def describe_images(self, **args):
        assert args['ImageIds'] == [DEPLOYMENT.image_id]
        return {'Images': [{'ImageId': DEPLOYMENT.image_id, 'OwnerId': ACCOUNT, 'State': 'available',
                            'RootDeviceName': DEPLOYMENT.root_device, 'Tags': tag_list(SqlImageInputsSha256='a' * 64)}]}

    def describe_launch_template_versions(self, **args):
        assert args == {'LaunchTemplateId': DEPLOYMENT.template_id, 'Versions': ['5']}
        data = {'ImageId': DEPLOYMENT.image_id, 'IamInstanceProfile': {'Arn': DEPLOYMENT.profile_arn},
                'MetadataOptions': {'HttpTokens': 'required'}, 'UserData': self.template_user_data,
                'BlockDeviceMappings': [{'DeviceName': DEPLOYMENT.root_device,
                                         'Ebs': {'Encrypted': True, 'VolumeType': 'gp3', 'DeleteOnTermination': True}}]}
        return {'LaunchTemplateVersions': [{'VersionNumber': 5, 'LaunchTemplateId': DEPLOYMENT.template_id,
                                            'LaunchTemplateData': data}]}

    def describe_instances(self, **args):
        assert set(args) == {'InstanceIds'}
        if args['InstanceIds'] == [SOURCE]:
            instances = [{'InstanceId': SOURCE, 'State': {'Name': self.source_state},
                          'Placement': {'AvailabilityZone': DEPLOYMENT.availability_zone},
                          'RootDeviceName': DEPLOYMENT.root_device, 'BlockDeviceMappings': [],
                          'Tags': tag_list(SqlProvisioningId=ORIGINAL.provisioning_id)}]
        else:
            assert args['InstanceIds'] == [CANDIDATE]
            instances = self.candidate if self.candidate and self.candidate_available else []
        return {'Reservations': [{'OwnerId': ACCOUNT, 'Instances': deepcopy(instances)}]}

    def describe_network_interfaces(self, Filters):
        if not self.candidate or not self.candidate_available:
            return {'NetworkInterfaces': []}
        host = self.candidate[0]
        assert Filters == [{'Name': 'subnet-id', 'Values': [host['SubnetId']]},
                           {'Name': 'tag:' + LAUNCH_TOKEN_TAG, 'Values': [host['ClientToken']]}]
        return {'NetworkInterfaces': [{'NetworkInterfaceId': CANDIDATE_ENI, 'OwnerId': ACCOUNT,
                   'VpcId': host['VpcId'], 'SubnetId': host['SubnetId'], 'Tags': self.eni_tags,
                   'Attachment': {'InstanceId': CANDIDATE, 'Status': 'attached', 'DeviceIndex': 0}}]}

    def describe_volumes(self, VolumeIds):
        root = {'VolumeId': CANDIDATE_ROOT, 'VolumeType': 'gp3', 'Encrypted': True,
                'AvailabilityZone': self.deployment.availability_zone,
                'Tags': tag_list(Role='root-ebs')}
        return {'Volumes': [deepcopy(self.data_disk if VolumeIds == [self.volume_id] else root)]}

    def run_instances(self, **args):
        binding = self.deployment
        self.invocations.append(('run_instances', args))
        self.eni_tags = args['TagSpecifications'][1]['Tags']
        assert args['TagSpecifications'][1]['ResourceType'] == 'network-interface'
        groups = [{'GroupId': binding.management_group_id}]
        root = {'DeviceName': binding.root_device,
                'Ebs': {'VolumeId': CANDIDATE_ROOT, 'DeleteOnTermination': True, 'Status': 'attached'}}
        self.candidate = [{'InstanceId': CANDIDATE, 'ClientToken': args['ClientToken'], 'ImageId': binding.image_id,
                           'SubnetId': binding.subnet_id, 'VpcId': binding.vpc_id,
                           'Placement': {'AvailabilityZone': binding.availability_zone},
                           'IamInstanceProfile': {'Arn': binding.profile_arn}, 'RootDeviceName': binding.root_device,
                           'MetadataOptions': {'HttpTokens': 'required'}, 'State': {'Name': 'running'},
                           'Tags': args['TagSpecifications'][0]['Tags'], 'SecurityGroups': groups,
                           'NetworkInterfaces': [{'NetworkInterfaceId': CANDIDATE_ENI,
                                                  'Attachment': {'DeviceIndex': 0}, 'Groups': groups,
                                                  'SubnetId': binding.subnet_id}],
                           'BlockDeviceMappings': [root], 'PrivateIpAddress': '10.0.1.50',
                           'LaunchTime': datetime.fromtimestamp(NOW, tz=datetime.fromisoformat('2026-01-01T00:00:00Z').tzinfo)}]
        if self.lose_launch:
            raise TimeoutError()
        return {'Instances': deepcopy(self.candidate)}

    def attach_volume(self, **args):
        self.invocations.append(('attach_volume', args))
        assert args == {'InstanceId': CANDIDATE, 'VolumeId': self.volume_id, 'Device': DATA_DEVICE}
        self.data_disk['State'] = 'in-use'
        self.data_disk['Attachments'] = [dict(args, State='attached', DeleteOnTermination=False)]
        self.candidate[0]['BlockDeviceMappings'].append({'DeviceName': DATA_DEVICE,
            'Ebs': {'VolumeId': self.volume_id, 'DeleteOnTermination': False, 'Status': 'attached'}})
        if self.lose_attach:
            raise TimeoutError()
        return {}


class FakeSsm:
    meta = META

    def __init__(self):
        self.online = True
        self.lose = False
        self.visible = True
        self.extra_page = False
        self.commands = []
        self.invocations = {}
        self.arguments = []

    def describe_instance_information(self, **args):
        assert args['Filters'] == [{'Key': 'InstanceIds', 'Values': [CANDIDATE]}]
        return {'InstanceInformationList': [{'InstanceId': CANDIDATE, 'PingStatus': 'Online', 'PlatformType': 'Linux',
                                             'AgentVersion': '3.3.2746.0'}] if self.online else []}

    def send_command(self, **args):
        self.arguments.append(args)
        idx = len(self.commands) + 1
        result = {key: args[key] for key in ('DocumentName', 'DocumentVersion', 'InstanceIds', 'Parameters', 'Comment')}
        result['CommandId'] = f'{COMMAND_ID[:-12]}{idx:012d}'
        self.commands.append(deepcopy(result))
        if self.lose:
            raise TimeoutError()
        return {'Command': result}

    def list_commands(self, **args):
        if not self.visible:
            return {'Commands': []}
        if self.extra_page and 'NextToken' not in args:
            return {'Commands': [], 'NextToken': 'later'}
        return {'Commands': [deepcopy(value) for value in self.commands
                             if args.get('CommandId', value['CommandId']) == value['CommandId']]}

    def complete(self, status, receipt=None, command=None):
        command = command or self.commands[-1]
        if receipt is None:
            host = json.loads(base64.b64decode(command['Parameters']['BindingBase64'][0]))
            host_status = ('VOLUME_MOUNTED' if command['Parameters']['Action'] == ['prepare-storage']
                           else 'SQL_DATABASE_VERIFIED')
            receipt = {'status': host_status, 'instanceId': CANDIDATE, 'attemptId': 'attempt',
                       'volumeId': host['volumeId'], 'sourceKind': host['source']['kind']}
        self.invocations[command['CommandId']] = {'InstanceId': CANDIDATE, 'CommandId': command['CommandId'],
            'PluginName': COMMAND_STEP, 'DocumentName': command['DocumentName'], 'DocumentVersion': command['DocumentVersion'],
            'Status': status, 'ResponseCode': 0 if status == 'Success' else 1, 'StandardOutputContent': json.dumps(receipt)}

    def get_command_invocation(self, **args):
        return self.invocations.get(args['CommandId'], {'Status': 'InProgress'})


class SameAzTests(unittest.TestCase):
    def setUp(self):
        self.clock = NOW
        self.ec2, self.ssm, self.ddb = FakeEc2(), FakeSsm(), FakeDynamo()
        sts = SimpleNamespace(meta=META, get_caller_identity=lambda: {'Account': ACCOUNT})
        self.admission = Admission('execution:incident', EXPIRES, DEPLOYMENT, ORIGINAL, FENCE, TLS, CONFIG,
                                   probe_secret=PROBE)
        self.grant = Mock(return_value=True)
        cloud = AwsRecovery(self.ec2, self.ssm, sts)
        self.service = RecoveryAdapter(cloud, DynamoReceipts(self.ddb, 'table-arn'),
                              lambda _: self.admission, self.grant, clock=lambda: self.clock)

    def run_start(self, action):
        return self.service.invoke(request(action))

    def run_poll(self, action):
        return self.service.invoke(poll(request(action)))

    def launch(self):
        self.assertEqual('IN_PROGRESS', self.run_start('prepare_sql_instance')['status'])
        observed = self.run_poll('prepare_sql_instance')
        self.assertEqual('SQL_INSTANCE_PREPARED', observed['code'], observed)
        return observed

    def attach(self):
        self.assertEqual('IN_PROGRESS', self.run_start('prepare_recovery_volume')['status'])
        observed = self.run_poll('prepare_recovery_volume')
        self.assertEqual('ORIGINAL_ATTACHMENT_VERIFIED', observed['code'], observed)
        return observed

    def mount(self):
        self.assertEqual('IN_PROGRESS', self.run_start('prepare_recovery_volume')['status'])
        self.ssm.complete('Success')
        observed = self.run_poll('prepare_recovery_volume')
        self.assertEqual('VOLUME_MOUNTED', observed['code'], observed)
        return observed

    def test_complete_original_only_recovery_with_one_permit_per_effect(self):
        launched = self.launch()
        self.assertEqual(CANDIDATE_ROOT, launched['result']['rootVolumeId'])
        self.assertEqual('attempt', launched['result']['provisioningId'])
        self.assertEqual(64, len(launched['result']['launchClientToken']))
        self.assertIn({'Key': 'SqlProvisioningId', 'Value': 'attempt'}, self.ec2.candidate[0]['Tags'])
        observed = self.attach()
        self.assertEqual(observed['result'], self.run_poll('prepare_recovery_volume')['result'])
        self.assertEqual([], self.ssm.arguments)
        self.mount()
        self.assertEqual('IN_PROGRESS', self.run_start('recover_database')['status'])
        self.ssm.complete('Success')
        result = self.run_poll('recover_database')
        self.assertEqual('SQL_DATABASE_VERIFIED', result['code'], result)
        self.assertEqual(DATA, result['result']['volumeId'])
        self.assertEqual(result['result'], self.run_start('recover_database')['result'])
        self.assertEqual(['launch-sql-candidate', 'attach-original-volume', 'mount-original-volume',
                          'recover-original-database'], [call.args[2] for call in self.grant.call_args_list])
        self.assertEqual(SOURCE_ROOT, self.grant.call_args_list[0].args[3]['sourceRootVolumeId'])
        self.assertEqual(CANDIDATE_ROOT, self.grant.call_args_list[1].args[3]['rootVolumeId'])
        self.assertEqual(DATA, self.grant.call_args_list[1].args[3]['dataVolumeId'])
        self.assertEqual(['run_instances', 'attach_volume'], [name for name, _ in self.ec2.invocations])
        self.assertEqual(2, len(self.ssm.arguments))
        for payload in self.ssm.arguments:
            self.assertEqual(DEPLOYMENT.document_sha256, payload['DocumentHash'])
            actual = json.loads(base64.b64decode(payload['Parameters']['BindingBase64'][0]))
            self.assertEqual({'kind': 'ORIGINAL_VOLUME'}, actual['source'])
            self.assertEqual(DATA, actual['volumeId'])
        self.assertEqual({'protected': True}, self.ddb.items['sql-primary'])
        self.assertEqual({'untouched': True}, self.ddb.items['sql-incident#incident'])

    def test_lost_launch_response_yields_one_candidate_even_with_delay_and_conflicting_operation(self):
        self.ec2.lose_launch = True
        self.ec2.candidate_available = False
        self.assertEqual('UNKNOWN', self.run_start('prepare_sql_instance')['status'])
        for _ in range(2):
            self.assertEqual('IN_PROGRESS', self.run_start('prepare_sql_instance')['status'])
        conflicting = dict(request(), operationId='different-launch')
        self.assertEqual('OPERATION_ID_CONFLICT', self.service.invoke(conflicting)['code'])
        self.ec2.candidate_available = True
        self.assertEqual('SUCCEEDED', self.run_poll('prepare_sql_instance')['status'])
        self.assertEqual(1, len(self.ec2.invocations))

    def test_a_simultaneous_start_can_only_observe_a_recorded_intent(self):
        def first_permit(*_):
            self.assertEqual('IN_PROGRESS', self.run_start('prepare_sql_instance')['status'])
            return True
        self.grant.side_effect = first_permit
        self.launch()
        self.grant.assert_called_once()
        self.assertEqual(1, len(self.ec2.invocations))

    def test_lost_attachment_and_mount_acknowledgements_are_reconciled(self):
        self.launch()
        self.ec2.lose_attach = True
        self.assertEqual('UNKNOWN', self.run_start('prepare_recovery_volume')['status'])
        self.assertEqual('ORIGINAL_ATTACHMENT_VERIFIED', self.run_poll('prepare_recovery_volume')['code'])
        self.ssm.lose = True
        self.ssm.visible = False
        self.assertEqual('UNKNOWN', self.run_start('prepare_recovery_volume')['status'])
        self.assertEqual('IN_PROGRESS', self.run_start('prepare_recovery_volume')['status'])
        self.ssm.visible = True
        self.ssm.extra_page = True
        self.ssm.complete('Success')
        self.assertEqual('VOLUME_MOUNTED', self.run_poll('prepare_recovery_volume')['code'])
        self.assertEqual(1, len(self.ssm.arguments))
        self.assertEqual(1, sum(name == 'attach_volume' for name, _ in self.ec2.invocations))

    def test_interrupted_host_recovery_stays_unknown_without_reissuing(self):
        self.launch()
        self.attach()
        self.mount()
        self.run_start('recover_database')
        self.ssm.complete('TimedOut')
        self.assertEqual('HOST_COMMAND_RESULT_UNKNOWN', self.run_poll('recover_database')['code'])
        self.assertEqual('UNKNOWN', self.run_start('recover_database')['status'])
        self.assertEqual(2, len(self.ssm.arguments))
        self.ssm.complete('Success', {'status': 'SQL_DATABASE_VERIFIED', 'volumeId': SOURCE_ROOT})
        self.assertEqual('SSM_HOST_RECEIPT_INVALID', self.run_poll('recover_database')['code'])

    def test_mount_waits_for_a_separate_permit_after_attachment_is_observed(self):
        self.launch()
        attachment = self.attach()
        self.grant.return_value = False
        self.assertEqual('AUTHORITY_DISPATCH_DENIED', self.run_start('prepare_recovery_volume')['code'])
        self.assertEqual(attachment['result'], self.run_poll('prepare_recovery_volume')['result'])
        self.assertEqual([], self.ssm.arguments)
        self.grant.return_value = True
        self.mount()
        self.assertEqual(1, len(self.ssm.arguments))

    def test_missing_command_after_deadline_is_unknown_and_readback_remains_allowed(self):
        self.launch()
        self.attach()
        self.ssm.lose = True
        self.run_start('prepare_recovery_volume')
        self.ssm.visible = False
        self.clock += 1000
        self.assertEqual('COMMAND_RESULT_UNKNOWN', self.run_poll('prepare_recovery_volume')['code'])
        self.assertEqual('UNKNOWN', self.run_start('prepare_recovery_volume')['status'])
        self.ssm.visible = True
        self.ssm.complete('Success')
        self.assertEqual('SUCCEEDED', self.run_poll('prepare_recovery_volume')['status'])
        self.assertEqual(1, len(self.ssm.arguments))

    def test_lost_write_ahead_receipt_grants_no_remote_effect(self):
        self.ddb.lose_revision = 2
        self.assertEqual('RECEIPT_WRITE_UNCONFIRMED', self.run_start('prepare_sql_instance')['code'])
        self.ddb.lose_revision = None
        self.assertEqual('IN_PROGRESS', self.run_start('prepare_sql_instance')['status'])
        self.grant.assert_not_called()
        self.assertEqual([], self.ec2.invocations)

    def test_denied_or_unconfirmed_authority_never_dispatches(self):
        self.grant.return_value = False
        self.assertEqual('AUTHORITY_DISPATCH_DENIED', self.run_start('prepare_sql_instance')['code'])
        self.grant.side_effect = TimeoutError()
        self.assertEqual('DISPATCH_PERMIT_UNCONFIRMED', self.run_start('prepare_sql_instance')['code'])
        self.assertEqual('IN_PROGRESS', self.run_start('prepare_sql_instance')['status'])
        self.assertEqual([], self.ec2.invocations)

    def test_invalid_lease_or_authorization_blocks_without_a_remote_effect(self):
        self.admission = replace(self.admission, lease_expires_at=int(NOW) + 60)
        self.assertEqual('LEASE_DEADLINE_MISMATCH', self.run_start('prepare_sql_instance')['code'])
        self.service.admit = lambda _: None
        self.assertEqual('AUTHORIZATION_INVALID', self.run_start('prepare_sql_instance')['code'])
        self.grant.assert_not_called()
        self.assertEqual([], self.ec2.invocations)

    def test_same_az_scope_and_root_are_verified_before_launch(self):
        cross_az = request()
        cross_az['input']['targetAzId'] = 'use1-az2'
        self.assertEqual('ORIGINAL_REQUIRES_SAME_AZ', self.service.invoke(cross_az)['code'])
        original = self.admission.origin
        self.admission = replace(self.admission, origin=replace(original, data_volume_id=SOURCE_ROOT))
        self.assertEqual('ORIGINAL_PROVENANCE_INVALID', self.run_start('prepare_sql_instance')['code'])
        self.admission = replace(self.admission, origin=original)
        self.ec2.template_user_data = 'fixture'
        self.assertEqual('LAUNCH_TEMPLATE_CONTRACT_MISMATCH', self.run_start('prepare_sql_instance')['code'])
        self.assertEqual([], self.ec2.invocations)

    def test_missing_fence_wrong_volume_proof_and_live_source_block_attachment(self):
        self.launch()
        self.admission = replace(self.admission, fence=None)
        self.assertEqual('FENCE_REQUIRED', self.run_start('prepare_recovery_volume')['code'])
        for bad in (replace(FENCE, data_volume_id=SOURCE_ROOT), replace(FENCE, source_reentry_excluded=False),
                    replace(FENCE, original_delete_on_termination=True), replace(FENCE, lease_epoch=7)):
            self.admission = replace(self.admission, fence=bad)
            self.assertEqual('FENCE_IDENTITY_OR_RETENTION_INVALID', self.run_start('prepare_recovery_volume')['code'])
        self.admission = replace(self.admission, fence=FENCE)
        self.ec2.source_state = 'stopped'
        self.assertEqual('SOURCE_TERMINATION_UNCONFIRMED', self.run_start('prepare_recovery_volume')['code'])
        self.assertEqual(1, len(self.ec2.invocations))

    def test_wrong_disk_metadata_and_foreign_attachments_are_refused_without_detaching(self):
        self.launch()
        disk = deepcopy(self.ec2.data_disk)
        invalid = [('Encrypted', False), ('AvailabilityZoneId', 'use1-az2'), ('KmsKeyId', 'wrong'),
                   ('SnapshotId', 'snap-foreign'), ('MultiAttachEnabled', True), ('VolumeType', 'gp2'),
                   ('Tags', tag_list(Project='demo', Environment='dev', Role='root-ebs')),
                   ('Attachments', [{'InstanceId': SOURCE, 'Device': DATA_DEVICE, 'State': 'attached'}])]
        for field, value in invalid:
            with self.subTest(field=field):
                self.ec2.data_disk = dict(disk, **{field: value})
                self.assertEqual('BLOCKED', self.run_start('prepare_recovery_volume')['status'])
        self.assertEqual(1, len(self.ec2.invocations))

    def test_attachment_with_deletion_enabled_or_management_ingress_never_mounts(self):
        self.launch()
        self.run_start('prepare_recovery_volume')
        self.ec2.data_disk['Attachments'][0]['DeleteOnTermination'] = True
        self.assertEqual('VOLUME_ATTACHMENT_CONFLICT', self.run_poll('prepare_recovery_volume')['code'])
        self.ec2.data_disk['Attachments'][0]['DeleteOnTermination'] = False
        self.ec2.management_ingress = [{'IpProtocol': 'tcp', 'FromPort': 1433, 'ToPort': 1433}]
        self.assertEqual('CANDIDATE_GROUP_NOT_ISOLATED', self.run_start('prepare_recovery_volume')['code'])
        self.assertEqual([], self.ssm.arguments)

    def test_tls_is_required_after_mount_and_recovery_revalidates_fencing(self):
        self.launch()
        self.attach()
        self.mount()
        self.admission = replace(self.admission, tls=None)
        self.assertEqual('TLS_HANDOFF_REQUIRED', self.run_start('recover_database')['code'])
        self.admission = replace(self.admission, tls=TLS)
        self.ec2.source_state = 'stopped'
        self.assertEqual('SOURCE_TERMINATION_UNCONFIRMED', self.run_start('recover_database')['code'])
        self.assertEqual(1, len(self.ssm.arguments))

    def test_poll_cannot_create_or_replace_a_receipt_and_rejects_another_lease(self):
        self.assertEqual('OPERATION_NOT_RECORDED', self.run_poll('prepare_sql_instance')['code'])
        self.launch()
        wrong_lease = dict(poll(request()), leaseEpoch=9)
        self.assertEqual('OPERATION_ID_CONFLICT', self.service.invoke(wrong_lease)['code'])
        row = self.ddb.items[request_key(request())]
        self.assertEqual('1', row['schema_version']['N'])

    def test_closed_ssm_wrapper_has_no_text_interpolation_and_uses_the_existing_bootstrap(self):
        document = json.loads((ROOT / 'recovery/sql-recovery-volume.ssm.json').read_text())
        step, = document['mainSteps']
        self.assertEqual(COMMAND_STEP, step['name'])
        self.assertTrue(all(item['interpolationType'] == 'ENV_VAR' for item in document['parameters'].values()))
        shell = '\n'.join(step['inputs']['runCommand'])
        self.assertNotIn('{{', shell)
        self.assertIn('ORIGINAL_VOLUME', shell)
        self.assertIn('/opt/terragrunt-demo/sql-backup/bootstrap.py', shell)
        subprocess.run(['bash', '-n'], input=shell, text=True, check=True)


if __name__ == '__main__':
    unittest.main()
