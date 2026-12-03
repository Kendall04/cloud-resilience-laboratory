"""EC2 and SSM operations for isolated recovery, plus read-only reconciliation."""

import base64
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re

from ebs_snapshots import (GENERATION_TAG, SOURCE_TAGS, TARGET_TAG, Policy, SnapshotRejected,
                           WriterVolume, read_recovery_snapshot)
from sql_backups import BackupRejected, WriterLineage, read_recovery_backup

DATA_DEVICE = '/dev/sdf'
COMMAND_STEP = 'bootstrapRecoveryVolume'
MIN_AGENT = (3, 3, 2746, 0)
NOT_FOUND = {'InvalidInstanceID.NotFound', 'InvalidVolume.NotFound', 'InvocationDoesNotExist'}
VOLUME_TOKEN_TAG = 'SqlRecoveryVolumeToken'
LAUNCH_TOKEN_TAG = 'SqlRecoveryLaunchToken'
INITIAL_VOLUME_TAG = 'SqlInitialVolume'
CREATE_REJECTIONS = {'InsufficientVolumeCapacity': 'CAPACITY_UNAVAILABLE',
                     'VolumeLimitExceeded': 'CAPACITY_UNAVAILABLE',
                     'InvalidSnapshot.NotFound': 'SNAPSHOT_NOT_AVAILABLE',
                     'InvalidKMSKey.InvalidState': 'VOLUME_KMS_UNAVAILABLE',
                     'KmsKeyNotAccessible': 'VOLUME_KMS_UNAVAILABLE',
                     'UnauthorizedOperation': 'VOLUME_CREATION_UNAUTHORIZED'}


class Rejected(RuntimeError):
    pass


class Unavailable(RuntimeError):
    pass


class EffectFailed(RuntimeError):
    """A service explicitly rejected a particular write."""

    def __init__(self, code, request_id):
        self.code = code
        self.evidence = {'awsRequestId': request_id}


def require(condition, code):
    if not condition:
        raise Rejected(code)


def error_response(error):
    response = getattr(error, 'response', {}) or {}
    code = response.get('Error', {}).get('Code') or ''
    return code.removeprefix('Client.'), response.get('ResponseMetadata', {}).get('RequestId')


def api(method, *, missing=False, rejected=None, **arguments):
    try:
        return method(**arguments)
    except Exception as error:
        code, request_id = error_response(error)
        if missing and code in NOT_FOUND:
            return None
        if rejected and code in rejected and isinstance(request_id, str) and re.fullmatch(r'[A-Za-z0-9-]{1,128}', request_id):
            raise EffectFailed(rejected[code], request_id) from None
        raise Unavailable('AWS_RESULT_UNCONFIRMED') from None


def tags(resource):
    items = resource.get('Tags', [])
    result = {item['Key']: item['Value'] for item in items}
    require(len(result) == len(items), 'RESOURCE_TAGS_AMBIGUOUS')
    return result


def timestamp(value):
    require(isinstance(value, datetime) and value.utcoffset() is not None, 'AWS_TIMESTAMP_INVALID')
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def parse_timestamp(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def one(response, field):
    if response is None:
        return None
    items = response[field]
    require(len(items) <= 1 and not response.get('NextToken'), 'AWS_READBACK_AMBIGUOUS')
    return items[0] if items else None


def b64(value):
    return base64.b64encode(value.encode()).decode()


class AwsRecovery:
    def __init__(self, ec2, ssm, sts, s3=None):
        self.ec2, self.ssm, self.sts, self.s3 = ec2, ssm, sts, s3
        for client in (ec2, ssm):
            # AttachVolume and SendCommand have no caller-supplied idempotency token.
            require(client.meta.config.retries.get('total_max_attempts') == 1, 'AWS_SDK_RETRIES_MUST_BE_DISABLED')

    @classmethod
    def from_session(cls, session, region):
        from botocore.config import Config
        config = Config(retries={'total_max_attempts': 1}, connect_timeout=3, read_timeout=5)
        return cls(*(session.client(service, region_name=region, config=config)
                     for service in ('ec2', 'ssm', 'sts', 's3')))

    def scope(self, binding):
        clients = [client for client in (self.ec2, self.ssm, self.sts, self.s3) if client is not None]
        require(all(client.meta.region_name == binding.region for client in clients) and
                api(self.sts.get_caller_identity).get('Account') == binding.account_id, 'AWS_SCOPE_MISMATCH')

    def isolation_group(self, binding):
        group = one(api(self.ec2.describe_security_groups, GroupIds=[binding.management_group_id]), 'SecurityGroups')
        require(group and group['GroupId'] == binding.management_group_id and group['OwnerId'] == binding.account_id
                and group['VpcId'] == binding.vpc_id and group.get('IpPermissions') == [], 'CANDIDATE_GROUP_NOT_ISOLATED')

    def launch_contract(self, binding):
        self.isolation_group(binding)
        subnet = one(api(self.ec2.describe_subnets, SubnetIds=[binding.subnet_id]), 'Subnets')
        require(subnet and subnet['SubnetId'] == binding.subnet_id and subnet['OwnerId'] == binding.account_id and
                subnet['VpcId'] == binding.vpc_id and subnet['State'] == 'available' and
                subnet['AvailabilityZone'] == binding.availability_zone and
                subnet['AvailabilityZoneId'] == binding.availability_zone_id and
                subnet['MapPublicIpOnLaunch'] is False, 'TARGET_SUBNET_MISMATCH')
        image = one(api(self.ec2.describe_images, ImageIds=[binding.image_id]), 'Images')
        require(image and image['ImageId'] == binding.image_id and image['OwnerId'] == binding.account_id and
                image['State'] == 'available' and image['RootDeviceName'] == binding.root_device and
                tags(image).get('SqlImageInputsSha256') == binding.image_inputs_sha256, 'AMI_BINDING_MISMATCH')
        template = one(api(self.ec2.describe_launch_template_versions, LaunchTemplateId=binding.template_id,
                           Versions=[binding.template_version]), 'LaunchTemplateVersions')
        require(template and template['LaunchTemplateId'] == binding.template_id and
                str(template['VersionNumber']) == binding.template_version, 'LAUNCH_TEMPLATE_MISMATCH')
        data = template['LaunchTemplateData']
        disks = data.get('BlockDeviceMappings', [])
        profile = data.get('IamInstanceProfile', {})
        require(data['ImageId'] == binding.image_id and not data.get('UserData') and
                data.get('MetadataOptions', {}).get('HttpTokens') == 'required' and
                (profile.get('Arn') == binding.profile_arn or
                 profile.get('Name') == binding.profile_arn.rsplit('/', 1)[-1]) and
                len(disks) == 1 and disks[0]['DeviceName'] == binding.root_device and
                disks[0]['Ebs']['Encrypted'] is True and disks[0]['Ebs']['VolumeType'] == 'gp3' and
                disks[0]['Ebs']['DeleteOnTermination'] is True, 'LAUNCH_TEMPLATE_CONTRACT_MISMATCH')

    def launch_tags(self, binding, token, provisioning_id):
        return {'Name': 'demo-dev-data-sql-instance', 'Environment': 'dev', 'Project': 'demo', 'Role': 'sql',
                'SqlProvisioningId': provisioning_id, LAUNCH_TOKEN_TAG: token,
                'SqlRecoveryLaunchTemplate': f'{binding.template_id}:{binding.template_version}'}

    def launch_input(self, binding, token, provisioning_id):
        interface_tags = {'Project': 'demo', 'Environment': 'dev', LAUNCH_TOKEN_TAG: token}
        return {'ClientToken': token, 'MinCount': 1, 'MaxCount': 1,
                'LaunchTemplate': {'LaunchTemplateId': binding.template_id, 'Version': binding.template_version},
                'NetworkInterfaces': [{'DeviceIndex': 0, 'SubnetId': binding.subnet_id,
                                       'Groups': [binding.management_group_id], 'AssociatePublicIpAddress': False}],
                'TagSpecifications': [
                    {'ResourceType': 'instance', 'Tags': [
                        {'Key': key, 'Value': value} for key, value in self.launch_tags(binding, token, provisioning_id).items()]},
                    {'ResourceType': 'network-interface', 'Tags': [
                        {'Key': key, 'Value': value} for key, value in interface_tags.items()]}]}

    def launch(self, **arguments):
        instances = api(self.ec2.run_instances, rejected={'InsufficientInstanceCapacity': 'CAPACITY_UNAVAILABLE'},
                        **arguments)['Instances']
        require(len(instances) == 1, 'RUN_INSTANCES_RESPONSE_AMBIGUOUS')
        return instances[0]['InstanceId']

    def attach(self, **arguments):
        api(self.ec2.attach_volume, **arguments)

    def confirm_snapshot(self, admission, now):
        binding, origin, expected = admission.deployment, admission.origin, admission.snapshot
        policy = Policy(binding.account_id, binding.region, binding.snapshot_policy_id)
        writer = WriterVolume(origin.data_volume_id, origin.generation, binding.data_key_arn,
                              parse_timestamp(expected.writer_activated_at),
                              parse_timestamp(expected.writer_deactivated_at) if expected.writer_deactivated_at else None)
        observed_at = datetime.fromtimestamp(now, timezone.utc)
        try:
            point = read_recovery_snapshot(self.ec2, policy, writer, expected.snapshot_id, now=observed_at,
                                           max_age=timedelta(seconds=binding.snapshot_max_age_seconds))
        except SnapshotRejected as error:
            raise Rejected(str(error)) from None
        except Exception as error:
            if error_response(error)[0] == 'InvalidSnapshot.NotFound':
                raise Rejected('SNAPSHOT_NOT_AVAILABLE') from None
            raise Unavailable('SNAPSHOT_READBACK_UNCONFIRMED') from None
        require(point.started_at == parse_timestamp(expected.started_at) and
                point.volume_size_gib == expected.volume_size_gib, 'SNAPSHOT_POINT_IDENTITY_MISMATCH')
        return {'snapshotId': point.snapshot_id, 'sourceVolumeId': point.source_volume_id,
                'sourceGeneration': point.generation, 'sourceAvailabilityZoneId': origin.availability_zone_id,
                'policyId': policy.policy_id, 'kmsKeyArn': point.kms_key_arn,
                'snapshotState': 'completed', 'snapshotStartedAt': timestamp(point.started_at),
                'snapshotCheckedAt': timestamp(observed_at), 'snapshotAgeSeconds': point.age_seconds,
                'consistency': 'EBS_CRASH_CONSISTENT'}

    def confirm_backup(self, admission, now):
        """Reread the exact S3 manifest and backup versions; never select another point."""
        require(self.s3 is not None, 'S3_BACKUP_READER_NOT_CONFIGURED')
        expected = admission.backup
        store = admission.backup_store()
        cutoff = expected.writer_deactivated_at
        writer = WriterLineage(expected.writer_generation, expected.writer_instance_id,
                               expected.writer_provisioning_id, expected.writer_data_volume_id,
                               parse_timestamp(expected.writer_activated_at),
                               parse_timestamp(cutoff) if cutoff else None)
        observed_at = datetime.fromtimestamp(now, timezone.utc)
        try:
            point = read_recovery_backup(self.s3, store, writer, expected.manifest_key, expected.manifest_version,
                                         now=observed_at, max_age=timedelta(seconds=expected.max_age_seconds))
        except BackupRejected as error:
            raise Rejected(str(error)) from None
        except Exception:
            raise Unavailable('BACKUP_READBACK_UNCONFIRMED') from None
        require((point.backup_version, point.sha256, point.bytes, point.started_at) ==
                (expected.backup_version, expected.sha256, expected.bytes, parse_timestamp(expected.started_at)),
                'BACKUP_POINT_IDENTITY_MISMATCH')
        return {'manifestKey': point.manifest_key, 'manifestVersion': point.manifest_version,
                'backupVersion': point.backup_version, 'sha256': point.sha256, 'bytes': point.bytes,
                'sourceGeneration': point.generation, 'sourceVolumeId': expected.writer_data_volume_id,
                'sqlVersion': point.sql_version, 'backupStartedAt': timestamp(point.started_at),
                'backupCompletedAt': timestamp(point.completed_at), 'backupCheckedAt': timestamp(observed_at),
                'backupAgeSeconds': point.age_seconds, 'decisionRef': expected.decision_ref,
                'admission': 'S3_EXACT_VERSIONS_AND_CHECKSUM', 'consistency': 'SQL_COPY_ONLY_FULL_BACKUP'}

    def confirm_first_backup(self, admission, manifest_key, manifest_version, now):
        """Independently confirm the producer's first point for the active lineage."""
        require(self.s3 is not None, 'S3_BACKUP_READER_NOT_CONFIGURED')
        source, binding = admission.origin, admission.deployment
        writer = WriterLineage(source.generation, source.instance_id, source.provisioning_id, source.data_volume_id,
                               parse_timestamp(admission.producer.activated_at))
        observed_at = datetime.fromtimestamp(now, timezone.utc)
        try:
            point = read_recovery_backup(self.s3, admission.backup_store(), writer, manifest_key, manifest_version,
                                         now=observed_at, max_age=timedelta(seconds=binding.backup_max_age_seconds))
        except BackupRejected as error:
            raise Rejected(str(error)) from None
        except Exception:
            raise Unavailable('BACKUP_READBACK_UNCONFIRMED') from None
        return {'manifestKey': point.manifest_key, 'manifestVersion': point.manifest_version,
                'backupVersion': point.backup_version, 'sha256': point.sha256, 'bytes': point.bytes,
                'sourceGeneration': point.generation, 'backupStartedAt': timestamp(point.started_at),
                'backupCompletedAt': timestamp(point.completed_at), 'backupCheckedAt': timestamp(observed_at),
                'backupAgeSeconds': point.age_seconds, 'admission': 'S3_EXACT_VERSIONS_AND_CHECKSUM'}

    def backup_volume_input(self, admission, candidate, token):
        binding, point = admission.deployment, admission.backup
        volume_tags = {**SOURCE_TAGS, VOLUME_TOKEN_TAG: token,
                       'SqlRecoveryCandidate': candidate['launchClientToken'],
                       'SqlRecoverySourceVolume': point.writer_data_volume_id,
                       'SqlRecoverySourceGeneration': str(point.writer_generation),
                       'SqlRecoveryBackupRun': point.manifest_key.rsplit('/', 2)[-2],
                       'SqlRecoveryBackupStartedAt': timestamp(parse_timestamp(point.started_at))}
        return {'AvailabilityZone': binding.availability_zone, 'VolumeType': 'gp3', 'Encrypted': True,
                'KmsKeyId': binding.data_key_arn, 'Size': binding.data_volume_size_gib, 'ClientToken': token,
                'TagSpecifications': [{'ResourceType': 'volume', 'Tags': [
                    {'Key': key, 'Value': value} for key, value in volume_tags.items()]}]}

    def empty_volume_input(self, admission, candidate, token):
        """Blank encrypted gp3 for the first writer; no snapshot, backup or earlier writer is involved."""
        binding = admission.deployment
        volume_tags = {**SOURCE_TAGS, VOLUME_TOKEN_TAG: token, 'SqlRecoveryCandidate': candidate['launchClientToken'],
                       INITIAL_VOLUME_TAG: 'EMPTY_DATABASE'}
        return {'AvailabilityZone': binding.availability_zone, 'VolumeType': 'gp3', 'Encrypted': True,
                'KmsKeyId': binding.data_key_arn, 'Size': binding.data_volume_size_gib, 'ClientToken': token,
                'TagSpecifications': [{'ResourceType': 'volume', 'Tags': [
                    {'Key': key, 'Value': value} for key, value in volume_tags.items()]}]}

    def require_standard_initialization(self, binding, snapshot_id):
        settings = api(self.ec2.describe_fast_snapshot_restores, Filters=[
            {'Name': 'snapshot-id', 'Values': [snapshot_id]},
            {'Name': 'availability-zone', 'Values': [binding.availability_zone]}])
        entry = one(settings, 'FastSnapshotRestores')
        require(entry is None or (entry.get('State') == 'disabled' and entry.get('SnapshotId') == snapshot_id
                                  and entry.get('AvailabilityZone') == binding.availability_zone),
                'STANDARD_VOLUME_INITIALIZATION_REQUIRED')

    def snapshot_volume_input(self, admission, candidate, token):
        binding, origin, point = admission.deployment, admission.origin, admission.snapshot
        volume_tags = {**SOURCE_TAGS, VOLUME_TOKEN_TAG: token,
                       'SqlRecoveryCandidate': candidate['launchClientToken'],
                       'SqlRecoverySourceVolume': origin.data_volume_id,
                       'SqlRecoverySourceGeneration': str(origin.generation),
                       'SqlRecoverySourceAzId': origin.availability_zone_id,
                       'SqlRecoverySnapshot': point.snapshot_id,
                       'SqlRecoverySnapshotStartedAt': timestamp(parse_timestamp(point.started_at)),
                       'SqlRecoverySnapshotPolicy': binding.snapshot_policy_id}
        return {'AvailabilityZone': binding.availability_zone, 'SnapshotId': point.snapshot_id,
                'VolumeType': 'gp3', 'Encrypted': True, 'KmsKeyId': binding.data_key_arn,
                'Size': point.volume_size_gib, 'ClientToken': token,
                'TagSpecifications': [{'ResourceType': 'volume', 'Tags': [
                    {'Key': key, 'Value': value} for key, value in volume_tags.items()]}]}

    def create_volume(self, **arguments):
        result = api(self.ec2.create_volume, rejected=CREATE_REJECTIONS, **arguments)
        volume_id = result.get('VolumeId', '')
        require(re.fullmatch(r'vol-[0-9a-f]{17}', volume_id), 'VOLUME_CREATE_RESPONSE_UNCONFIRMED')
        return volume_id

    def find_created_disk(self, parameters, dispatch):
        # DescribeVolumes has no ClientToken filter. Search by the deterministic
        # creation tag alone so an unexpected AZ or snapshot stays visible.
        result = api(self.ec2.describe_volumes, Filters=[
            {'Name': 'tag:' + VOLUME_TOKEN_TAG, 'Values': [parameters['ClientToken']]}])
        disk = one(result, 'Volumes')
        known = dispatch.get('remoteId') if dispatch else None
        require(disk is None or known is None or disk['VolumeId'] == known, 'CREATED_VOLUME_READBACK_AMBIGUOUS')
        return self.disk(known) if disk is None and known else disk

    def verify_created_disk(self, binding, source, candidate, disk, params, *, requested_at=None, now=None):
        # A snapshot copy and a blank restore or initial target differ only in their source snapshot and tags.
        expected = {tag['Key']: tag['Value'] for tag in params['TagSpecifications'][0]['Tags']}
        label = 'SNAPSHOT' if params.get('SnapshotId') else 'EMPTY' if INITIAL_VOLUME_TAG in expected else 'BACKUP'
        actual = tags(disk)
        excluded = (candidate['rootVolumeId'],) + ((source.root_volume_id, source.data_volume_id) if source else ())
        require(re.fullmatch(r'vol-[0-9a-f]{17}', disk['VolumeId']) and disk['VolumeId'] not in excluded and
                disk.get('OwnerId', binding.account_id) == binding.account_id and
                disk.get('AvailabilityZoneId', binding.availability_zone_id) == binding.availability_zone_id and
                all(disk.get(key) == params[key] for key in
                    ('AvailabilityZone', 'VolumeType', 'Encrypted', 'KmsKeyId', 'Size')) and
                (disk.get('SnapshotId') or '') == params.get('SnapshotId', '') and
                disk.get('MultiAttachEnabled', False) is False and disk.get('FastRestored', False) is False and
                disk.get('VolumeInitializationRate') is None and
                TARGET_TAG not in actual and GENERATION_TAG not in actual and
                all(actual.get(key) == value for key, value in expected.items()), f'{label}_VOLUME_IDENTITY_MISMATCH')
        if requested_at is not None:
            created = disk.get('CreateTime')
            require(isinstance(created, datetime) and created.utcoffset() is not None and
                    requested_at - 5 <= created.timestamp() <= now + 5, f'{label}_VOLUME_CREATION_TIME_MISMATCH')

    def instances(self, binding, **arguments):
        raw = api(self.ec2.describe_instances, missing=True, **arguments)
        if raw is None:
            return []
        require(not raw.get('NextToken'), 'INSTANCE_READBACK_INCOMPLETE')
        instances = []
        for reservation in raw['Reservations']:
            require(reservation.get('OwnerId') == binding.account_id, 'INSTANCE_OWNER_MISMATCH')
            instances.extend(reservation['Instances'])
        return instances

    def candidate(self, binding, source, token, provisioning_id, expected_id):
        source_id = source.instance_id if source else None
        source_disks = (source.data_volume_id, source.root_volume_id) if source else ()
        interface_id = None
        if expected_id is None:
            # DescribeInstances without explicit IDs can fail during an outage
            # in any AZ. Resolve the destination instance through its primary ENI.
            witness = one(api(self.ec2.describe_network_interfaces, Filters=[
                {'Name': 'subnet-id', 'Values': [binding.subnet_id]},
                {'Name': 'tag:' + LAUNCH_TOKEN_TAG, 'Values': [token]}]), 'NetworkInterfaces')
            if witness is None:
                return None
            require(witness['OwnerId'] == binding.account_id and witness['VpcId'] == binding.vpc_id and
                    witness['SubnetId'] == binding.subnet_id and tags(witness).get(LAUNCH_TOKEN_TAG) == token,
                    'CANDIDATE_ENI_MISMATCH')
            attachment = witness.get('Attachment', {})
            expected_id = attachment.get('InstanceId')
            if not expected_id or attachment.get('Status') == 'attaching':
                return None
            require(re.fullmatch(r'i-[0-9a-f]{17}', expected_id) and expected_id != source_id and
                    attachment.get('Status') == 'attached' and attachment.get('DeviceIndex') == 0,
                    'CANDIDATE_ENI_ATTACHMENT_MISMATCH')
            interface_id = witness['NetworkInterfaceId']
        matches = self.instances(binding, InstanceIds=[expected_id])
        if not matches:
            return None
        require(len(matches) == 1, 'CANDIDATE_READBACK_AMBIGUOUS')
        host = matches[0]
        identity = host['InstanceId']
        candidate_tags = tags(host)
        require(identity != source_id and expected_id == identity and
                re.fullmatch(r'i-[0-9a-f]{17}', identity) and
                host.get('ClientToken') == token and host['ImageId'] == binding.image_id and
                host['SubnetId'] == binding.subnet_id and host['VpcId'] == binding.vpc_id and
                host['Placement']['AvailabilityZone'] == binding.availability_zone and
                host.get('IamInstanceProfile', {}).get('Arn') == binding.profile_arn and
                host['MetadataOptions']['HttpTokens'] == 'required' and
                all(candidate_tags.get(key) == value for key, value in self.launch_tags(binding, token, provisioning_id).items()),
                'CANDIDATE_IDENTITY_MISMATCH')
        status = host['State']['Name']
        require(status in ('pending', 'running'), 'CANDIDATE_NOT_RUNNING')
        interfaces = host['NetworkInterfaces']
        require(len(interfaces) == 1 and interfaces[0]['Attachment']['DeviceIndex'] == 0 and
                (interface_id is None or interfaces[0]['NetworkInterfaceId'] == interface_id) and
                interfaces[0]['SubnetId'] == binding.subnet_id and not interfaces[0].get('Association') and
                not interfaces[0].get('Ipv6Addresses') and not host.get('PublicIpAddress') and
                [group['GroupId'] for group in interfaces[0]['Groups']] == [binding.management_group_id] and
                [group['GroupId'] for group in host['SecurityGroups']] == [binding.management_group_id],
                'CANDIDATE_NETWORK_NOT_ISOLATED')
        self.isolation_group(binding)
        mappings = host['BlockDeviceMappings']
        root = [mapping['Ebs'] for mapping in mappings if mapping['DeviceName'] == binding.root_device]
        require(host['RootDeviceName'] == binding.root_device and
                all(mapping['DeviceName'] in (binding.root_device, DATA_DEVICE) for mapping in mappings),
                'CANDIDATE_UNEXPECTED_DISK_MAPPING')
        if status == 'pending' or not root:
            return None
        require(len(root) == 1 and root[0].get('DeleteOnTermination') is True and
                root[0]['VolumeId'] not in source_disks, 'ROOT_VOLUME_MISMATCH')
        root_volume = self.disk(root[0]['VolumeId'])
        if root_volume is None:
            return None
        require(root_volume['VolumeType'] == 'gp3' and root_volume['Encrypted'] is True and
                root_volume['AvailabilityZone'] == binding.availability_zone and
                tags(root_volume).get('Role') == 'root-ebs', 'ROOT_VOLUME_MISMATCH')
        address = host['PrivateIpAddress']
        require(ipaddress.IPv4Address(address).is_private, 'CANDIDATE_PRIVATE_ADDRESS_REQUIRED')
        return {'instanceId': identity, 'rootVolumeId': root[0]['VolumeId'], 'provisioningId': provisioning_id,
                'launchClientToken': token, 'availabilityZone': binding.availability_zone,
                'availabilityZoneId': binding.availability_zone_id, 'subnetId': binding.subnet_id,
                'privateIp': address, 'launchTime': timestamp(host['LaunchTime']), 'imageId': binding.image_id,
                'sqlProductVersion': binding.sql_product_version, 'packageSha256': binding.package_sha256,
                'dataMappings': [mapping for mapping in mappings if mapping['DeviceName'] == DATA_DEVICE]}

    def disk(self, volume_id):
        volume = one(api(self.ec2.describe_volumes, missing=True, VolumeIds=[volume_id]), 'Volumes')
        require(volume is None or volume['VolumeId'] == volume_id, 'VOLUME_IDENTITY_MISMATCH')
        return volume

    def fenced_source(self, binding, source):
        matches = self.instances(binding, InstanceIds=[source.instance_id])
        require(len(matches) == 1 and matches[0]['InstanceId'] == source.instance_id, 'SOURCE_TERMINATION_UNCONFIRMED')
        host = matches[0]
        roots = [item['Ebs']['VolumeId'] for item in host.get('BlockDeviceMappings', [])
                 if item['DeviceName'] == host.get('RootDeviceName')]
        require(host['State']['Name'] == 'terminated' and
                host['Placement']['AvailabilityZone'] == source.availability_zone and
                tags(host).get('SqlProvisioningId') == source.provisioning_id and
                (not roots or roots == [source.root_volume_id]), 'SOURCE_TERMINATION_UNCONFIRMED')

    def original(self, binding, source, candidate):
        disk = self.disk(source.data_volume_id)
        volume_tags = tags(disk) if disk else {}
        require(disk and candidate['rootVolumeId'] != source.data_volume_id and
                disk.get('OwnerId', binding.account_id) == binding.account_id and
                disk['AvailabilityZone'] == binding.availability_zone and
                disk.get('AvailabilityZoneId', binding.availability_zone_id) == binding.availability_zone_id and
                disk['VolumeType'] == 'gp3' and disk.get('MultiAttachEnabled', False) is False and
                disk['Encrypted'] is True and disk['KmsKeyId'] == binding.data_key_arn and
                disk.get('SnapshotId', '') == source.snapshot_id and
                disk['CreateTime'] == parse_timestamp(source.created_at) and
                all(volume_tags.get(key) == value for key, value in SOURCE_TAGS.items()) and
                volume_tags.get(GENERATION_TAG) == str(source.generation) and TARGET_TAG not in volume_tags,
                'VOLUME_IDENTITY_OR_PROVENANCE_MISMATCH')
        return disk

    def attachment(self, disk, candidate):
        volume_id = disk['VolumeId']
        attachments = disk['Attachments']
        mappings = candidate['dataMappings']
        require(len(mappings) <= 1 and all(item['Ebs'].get('VolumeId') == volume_id and
                item['Ebs'].get('DeleteOnTermination') is False for item in mappings),
                'CANDIDATE_DATA_DEVICE_CONFLICT')
        if not attachments:
            require(not mappings and disk['State'] == 'available', 'VOLUME_NOT_SAFELY_AVAILABLE')
            return 'available'
        require(len(attachments) == 1, 'VOLUME_ATTACHMENT_CONFLICT')
        attach = attachments[0]
        require(attach['InstanceId'] == candidate['instanceId'] and attach['Device'] == DATA_DEVICE and
                attach.get('VolumeId', volume_id) == volume_id and
                attach['State'] in ('attaching', 'attached') and attach.get('DeleteOnTermination') is not True,
                'VOLUME_ATTACHMENT_CONFLICT')
        if (attach['State'] == 'attached' and mappings and disk['State'] == 'in-use' and
                attach.get('DeleteOnTermination') is False and mappings[0]['Ebs']['Status'] == 'attached'):
            return 'attached'
        return 'attaching'

    def hydration(self, volume_id, zone_id, now):
        """One sample of snapshot hydration. Progress and its estimate exist only while AWS reports them."""
        sample = {'mode': 'STANDARD', 'progressPercent': None, 'estimatedSecondsRemaining': None,
                  'observedAt': timestamp(datetime.fromtimestamp(now, timezone.utc))}
        try:
            item = one(api(self.ec2.describe_volume_status, VolumeIds=[volume_id], missing=True), 'VolumeStatuses')
            if item is None or item.get('VolumeId') != volume_id or item.get('AvailabilityZoneId', zone_id) != zone_id:
                return sample
            details = item.get('InitializationStatusDetails', {})
            if details.get('InitializationType') != 'default':
                return sample
            percent, remaining = details.get('Progress'), details.get('EstimatedTimeToCompleteInSeconds')
            if type(percent) is int and 0 <= percent <= 100:
                sample['progressPercent'] = percent
            if type(remaining) is int and remaining >= 0:
                sample['estimatedSecondsRemaining'] = remaining
        except (Unavailable, Rejected, KeyError, TypeError, AttributeError):
            # Sampling is optional and never gates attach or SQL recovery.
            pass
        return sample

    def online(self, instance_id):
        response = api(self.ssm.describe_instance_information, Filters=[{'Key': 'InstanceIds', 'Values': [instance_id]}])
        info = one(response, 'InstanceInformationList')
        if info is None or info['PingStatus'] != 'Online':
            return False
        require(info['InstanceId'] == instance_id and info['PlatformType'] == 'Linux', 'SSM_CANDIDATE_MISMATCH')
        version = info.get('AgentVersion', '')
        require(re.fullmatch(r'[0-9]+(?:\.[0-9]+){3}', version) and
                tuple(map(int, version.split('.'))) >= MIN_AGENT, 'SSM_AGENT_VERSION_TOO_OLD')
        return True

    def command_input(self, admission, request, instance_id, volume_id, action, deadline, now, request_hash,
                      source=None):
        binding = admission.deployment
        require(deadline - now >= 30, 'SSM_DISPATCH_WINDOW_EXPIRED')
        host = {'schemaVersion': 1, 'attemptId': request['attemptId'], 'accountId': binding.account_id,
                'region': binding.region, 'instanceId': instance_id, 'imageId': binding.image_id,
                'packageSha256': binding.package_sha256, 'configSha256': binding.config_sha256,
                'caDerSha256': binding.ca_der_sha256, 'volumeId': volume_id,
                'source': source or {'kind': admission.source_kind}}
        body = json.dumps(host, sort_keys=True, separators=(',', ':'))
        config = b64(admission.public_backup_config) if action == 'recover-database' else '-'
        probe = b64(json.dumps(admission.probe_secret, sort_keys=True, separators=(',', ':'))) if action == 'recover-database' else '-'
        return {'InstanceIds': [instance_id], 'DocumentName': binding.document_name,
                'DocumentVersion': binding.document_version, 'DocumentHashType': 'Sha256',
                'DocumentHash': binding.document_sha256, 'Comment': 'sql-recovery:' + request_hash,
                'TimeoutSeconds': min(45, int(deadline - now)),
                'Parameters': {'Action': [action], 'BindingBase64': [b64(body)], 'ConfigBase64': [config],
                               'ProbeBase64': [probe],
                               'DeadlineEpoch': [str(deadline)]}}

    def send(self, **arguments):
        result = api(self.ssm.send_command, **arguments)
        return result['Command']['CommandId']

    def command_invocation(self, effect, instance_id, plugin, *, typed_failure=False):
        expected = effect['params']
        known = effect.get('remoteId')
        token = None
        matches = []
        window = datetime.fromtimestamp(effect['requestedAt'] - 5, timezone.utc)
        for _ in range(4):
            query = {'CommandId': known} if known else {'Filters': [
                {'key': 'DocumentName', 'value': expected['DocumentName']},
                {'key': 'InvokedAfter', 'value': timestamp(window)}], 'MaxResults': 50}
            if token:
                query['NextToken'] = token
            result = api(self.ssm.list_commands, **query)
            matches.extend(command for command in result['Commands']
                           if command.get('Comment') == expected['Comment'])
            token = result.get('NextToken')
            if not token:
                break
        require(not token and len(matches) <= 1, 'SSM_COMMAND_DISCOVERY_AMBIGUOUS')
        if not matches:
            return None
        observed = matches[0]
        command_id = observed['CommandId']
        require(all(observed.get(field) == expected[field] for field in
                    ('DocumentName', 'DocumentVersion', 'InstanceIds', 'Parameters')) and
                (known is None or known == command_id) and
                re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', command_id),
                'SSM_COMMAND_IDENTITY_MISMATCH')
        invocation = api(self.ssm.get_command_invocation, missing=True, CommandId=command_id,
                         InstanceId=instance_id, PluginName=plugin)
        if invocation is None or invocation['Status'] in ('Pending', 'InProgress', 'Delayed', 'Cancelling'):
            return None
        require(invocation['InstanceId'] == instance_id and invocation['CommandId'] == command_id and
                invocation['DocumentName'] == expected['DocumentName'] and
                invocation['DocumentVersion'] == expected['DocumentVersion'] and
                invocation['PluginName'] == plugin, 'SSM_INVOCATION_IDENTITY_MISMATCH')
        if typed_failure and invocation['Status'] == 'Failed' and invocation.get('ResponseCode') == 1:
            return invocation
        require(invocation['Status'] == 'Success' and invocation['ResponseCode'] == 0, 'HOST_COMMAND_RESULT_UNKNOWN')
        return invocation

    def command_result(self, effect, instance_id, attempt_id, volume_id, source_kind, success, failures=()):
        invocation = self.command_invocation(effect, instance_id, COMMAND_STEP, typed_failure=bool(failures))
        if invocation is None:
            return None
        output = invocation.get('StandardOutputContent', '')
        failed = invocation['Status'] != 'Success'
        unreadable = 'HOST_COMMAND_RESULT_UNKNOWN' if failed else 'SSM_HOST_RECEIPT_INVALID'
        require(len(output) <= 2048, unreadable)
        try:
            receipt = json.loads(output)
        except ValueError:
            raise Rejected(unreadable) from None
        result = {'commandId': invocation['CommandId']}
        if failed:
            # Only a closed code proves that the host stopped before SQL RESTORE.
            require(isinstance(receipt, dict) and set(receipt) == {'status', 'code'} and
                    receipt['status'] == 'FAILED' and receipt['code'] in failures, 'HOST_COMMAND_RESULT_UNKNOWN')
            result['failure'] = receipt['code']
        else:
            # An image without host timings still returns the same receipt.
            steps = receipt.pop('timings', None) if isinstance(receipt, dict) else None
            require(receipt == {'status': success, 'instanceId': instance_id, 'volumeId': volume_id,
                                'attemptId': attempt_id, 'sourceKind': source_kind}, 'SSM_HOST_RECEIPT_INVALID')
            if steps is not None:
                result['hostTimings'] = host_timings(steps)
        return result | timings(invocation)


def host_timings(value):
    """The host's monotonic step durations: bounded names and integers only, never output or SQL."""
    def durations(items):
        return (isinstance(items, dict) and len(items) <= 16 and
                all(isinstance(name, str) and re.fullmatch(r'[A-Za-z]{1,32}', name) and
                    type(milliseconds) is int and 0 <= milliseconds <= 86400000 for name, milliseconds in items.items()))
    require(isinstance(value, dict) and {'startedAt', 'mode', 'stepsMs', 'totalMs'} <= set(value) <=
            {'startedAt', 'mode', 'stepsMs', 'totalMs', 'databaseStagesMs'} and
            isinstance(value['startedAt'], str) and
            re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z', value['startedAt']) and
            value['mode'] in ('EXECUTED', 'VERIFIED', 'RECONCILED') and
            type(value['totalMs']) is int and 0 <= value['totalMs'] <= 86400000 and durations(value['stepsMs']) and
            durations(value.get('databaseStagesMs', {})), 'SSM_HOST_RECEIPT_INVALID')
    return value


def timings(invocation):
    """Optional SSM execution times; an unreadable value is omitted, never guessed."""
    result = {}
    for field, name in (('ExecutionStartDateTime', 'ssmStartedAt'), ('ExecutionEndDateTime', 'ssmEndedAt')):
        value = invocation.get(field)
        if value:
            try:
                result[name] = timestamp(parse_timestamp(value))
            except (Rejected, ValueError, TypeError, AttributeError):
                continue
    return result
