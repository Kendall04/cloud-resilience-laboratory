"""Read-only DEV SQL snapshot inventory and recovery admission."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import re

TARGET_TAG = 'SqlSnapshotTarget'
TARGET_VALUE = 'dev-active-sql-data'
GENERATION_TAG = 'SqlWriterGeneration'
MARKER_TAG = 'SqlSnapshotPolicy'
MARKER_VALUE = 'dev-sql-data'
POLICY_TAG = 'aws:dlm:lifecycle-policy-id'
SCHEDULE_TAG = 'aws:dlm:lifecycle-schedule-name'
SCHEDULE_NAME = 'sql-data-crash-consistent'
SOURCE_TAGS = {'Project': 'demo', 'Environment': 'dev', 'Role': 'sql-data'}
DEFAULT_MAX_AGE = timedelta(hours=4)


class SnapshotRejected(ValueError):
    """An EC2 snapshot readback does not qualify for automatic recovery."""


def _require(condition, code):
    if not condition:
        raise SnapshotRejected(code)


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _aware(value):
    return isinstance(value, datetime) and value.utcoffset() is not None


@dataclass(frozen=True)
class Policy:
    account_id: str
    region: str
    policy_id: str

    def __post_init__(self):
        _require(_matches(r'[0-9]{12}', self.account_id) and
                 _matches(r'[a-z]{2}(?:-[a-z]+)+-[0-9]', self.region) and
                 _matches(r'policy-[0-9a-f]{17}', self.policy_id), 'INVALID_SNAPSHOT_POLICY_BINDING')


@dataclass(frozen=True)
class WriterVolume:
    volume_id: str
    generation: int
    kms_key_arn: str
    activated_at: datetime
    deactivated_at: datetime | None = None

    def __post_init__(self):
        _require(_matches(r'vol-[0-9a-f]{17}', self.volume_id), 'INVALID_SQL_VOLUME_ID')
        active_volume_tags(self.generation)
        _require(_aware(self.activated_at) and (self.deactivated_at is None or
                 (_aware(self.deactivated_at) and self.deactivated_at > self.activated_at)),
                 'INVALID_SQL_WRITER_WINDOW')


@dataclass(frozen=True)
class RecoverySnapshot:
    snapshot_id: str
    source_volume_id: str
    generation: int
    started_at: datetime
    age_seconds: int
    kms_key_arn: str
    volume_size_gib: int


def active_volume_tags(generation):
    """Tags for the coordinator to write atomically after writer admission."""
    _require(type(generation) is int and generation > 0, 'INVALID_SQL_WRITER_GENERATION')
    return {TARGET_TAG: TARGET_VALUE, GENERATION_TAG: str(generation)}


def _tags(snapshot):
    tags = {}
    for entry in snapshot.get('Tags') or []:
        key, value = entry.get('Key'), entry.get('Value')
        _require(isinstance(key, str) and isinstance(value, str) and key not in tags,
                 'INVALID_SNAPSHOT_TAGS')
        tags[key] = value
    return tags


def _verify_policy(snapshot, policy):
    _require(snapshot.get('OwnerId') == policy.account_id, 'FOREIGN_SNAPSHOT_OWNER')
    _require(_matches(r'snap-[0-9a-f]{17}', snapshot.get('SnapshotId')), 'INVALID_SNAPSHOT_ID')
    tags = _tags(snapshot)
    _require(tags.get(POLICY_TAG) == policy.policy_id, 'FOREIGN_SNAPSHOT_POLICY')
    return tags


def _verify_client(ec2, policy):
    _require(ec2.meta.region_name == policy.region, 'FOREIGN_SNAPSHOT_REGION')


def list_policy_snapshots(ec2, policy, *, volume_id=None):
    """Return all points owned by this policy, including pending or stale points.

    Do not filter by schedule or copied tags here: teardown must also see policy
    snapshots whose custom tags or former schedule require reconciliation.
    """
    _verify_client(ec2, policy)
    filters = [{'Name': 'tag:' + POLICY_TAG, 'Values': [policy.policy_id]}]
    if volume_id is not None:
        _require(_matches(r'vol-[0-9a-f]{17}', volume_id), 'INVALID_SQL_VOLUME_ID')
        filters.append({'Name': 'volume-id', 'Values': [volume_id]})
    seen = set()
    pages = ec2.get_paginator('describe_snapshots').paginate(OwnerIds=[policy.account_id], Filters=filters)
    for page in pages:
        for snapshot in page['Snapshots']:
            _verify_policy(snapshot, policy)
            if volume_id is not None:
                _require(snapshot.get('VolumeId') == volume_id, 'FOREIGN_SNAPSHOT_VOLUME')
            identity = snapshot['SnapshotId']
            _require(identity not in seen, 'AMBIGUOUS_SNAPSHOT_INVENTORY')
            seen.add(identity)
            yield snapshot


def validate_recovery_snapshot(snapshot, policy, source, *, now, max_age=DEFAULT_MAX_AGE):
    """Admit one point from the exact authorized generation and time window."""
    _require(_aware(now) and isinstance(max_age, timedelta) and max_age > timedelta(0),
             'INVALID_SNAPSHOT_FRESHNESS_RULE')
    tags = _verify_policy(snapshot, policy)
    _require(tags.get(SCHEDULE_TAG) == SCHEDULE_NAME and tags.get(MARKER_TAG) == MARKER_VALUE,
             'FOREIGN_SNAPSHOT_SCHEDULE')
    _require(all(tags.get(key) == value for key, value in SOURCE_TAGS.items()),
             'FOREIGN_SNAPSHOT_ENVIRONMENT_OR_ROLE')
    _require(snapshot.get('VolumeId') == source.volume_id, 'FOREIGN_SNAPSHOT_VOLUME')
    _require(all(tags.get(key) == value for key, value in active_volume_tags(source.generation).items()),
             'FOREIGN_SNAPSHOT_GENERATION')
    zone = snapshot.get('AvailabilityZone')
    # EC2 reports TransferType 'standard' on ordinary DLM snapshots too; only a time-based copy is refused here.
    # A copy of any kind already fails the exact VolumeId check above.
    _require(snapshot.get('State') == 'completed' and snapshot.get('StorageTier', 'standard') == 'standard'
             and not snapshot.get('OutpostArn') and snapshot.get('TransferType', 'standard') == 'standard'
             and (zone is None or _matches(re.escape(policy.region) + r'[a-z]', zone)),
             'SNAPSHOT_NOT_READY')
    key_prefix = f'arn:aws:kms:{policy.region}:{policy.account_id}:key/'
    _require(_matches(re.escape(key_prefix) + r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', source.kms_key_arn)
             and snapshot.get('Encrypted') is True and snapshot.get('KmsKeyId') == source.kms_key_arn,
             'SNAPSHOT_ENCRYPTION_MISMATCH')
    started = snapshot.get('StartTime')
    _require(_aware(started) and source.activated_at <= started <= now and
             (source.deactivated_at is None or started < source.deactivated_at),
             'SNAPSHOT_OUTSIDE_WRITER_WINDOW')
    age = now - started
    _require(age <= max_age, 'SNAPSHOT_TOO_OLD')
    size = snapshot.get('VolumeSize')
    _require(type(size) is int and size > 0, 'INVALID_SNAPSHOT_VOLUME_SIZE')
    return RecoverySnapshot(snapshot['SnapshotId'], source.volume_id, source.generation, started,
                            int(age.total_seconds()), source.kms_key_arn, size)


def discover_recovery_snapshots(ec2, policy, source, *, now, max_age=DEFAULT_MAX_AGE):
    """Return (eligible newest first, rejected by ID) for the selected writer."""
    eligible, rejected = [], {}
    for snapshot in list_policy_snapshots(ec2, policy, volume_id=source.volume_id):
        try:
            eligible.append(validate_recovery_snapshot(snapshot, policy, source, now=now, max_age=max_age))
        except SnapshotRejected as error:
            rejected[snapshot['SnapshotId']] = str(error)
    eligible.sort(key=lambda snapshot: (snapshot.started_at, snapshot.snapshot_id), reverse=True)
    return eligible, rejected


def read_recovery_snapshot(ec2, policy, source, snapshot_id, *, now, max_age=DEFAULT_MAX_AGE):
    """Refresh the selected exact ID before any later restore operation."""
    _verify_client(ec2, policy)
    _require(_matches(r'snap-[0-9a-f]{17}', snapshot_id), 'INVALID_SNAPSHOT_ID')
    snapshots = ec2.describe_snapshots(OwnerIds=[policy.account_id], SnapshotIds=[snapshot_id])['Snapshots']
    _require(len(snapshots) == 1 and snapshots[0].get('SnapshotId') == snapshot_id,
             'SNAPSHOT_ID_NOT_CONFIRMED')
    return validate_recovery_snapshot(snapshots[0], policy, source, now=now, max_age=max_age)
