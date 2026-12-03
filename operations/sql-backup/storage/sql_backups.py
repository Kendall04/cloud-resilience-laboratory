"""Read-only selection and exact revalidation of SQL backups in versioned S3.

The producer publishes one immutable run per backup: `<prefix>/runs/<id>/database.bak`
and then its `manifest.json`, each written once with SSE-KMS. A manifest binds the
backup version, byte length, SHA-256 and the writer lineage that produced it.
Metadata admission here never replaces the host's full download, SHA-256 and
SQL `RESTORE VERIFYONLY` before restore.
"""

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import re

DEFAULT_MAX_AGE = timedelta(hours=4)
MIN_RETENTION_MARGIN = timedelta(hours=24)
MANIFEST_LIMIT = 65536
INVENTORY_LIMIT = 2000
MANIFEST_FIELDS = {'SchemaVersion', 'Id', 'Database', 'StartedUtc', 'CompletedUtc', 'SqlVersion', 'RecoveryModel',
                   'Length', 'Sha256', 'NativeChecksumVerified', 'TextKeyArn', 'BackupKey', 'BackupVersion', 'Writer'}
WRITER_FIELDS = {'Generation', 'InstanceId', 'ProvisioningId', 'DataVolumeId', 'ActivatedUtc'}
MISSING = {'NoSuchKey', 'NoSuchVersion', 'NotFound', '404'}
VERSION = r'[A-Za-z0-9._+=/-]{1,1024}'
UTC = r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|\+00:00)'


class BackupRejected(ValueError):
    """An exact S3 point does not qualify for the requested recovery."""


def _require(condition, code):
    if not condition:
        raise BackupRejected(code)


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _aware(value):
    return isinstance(value, datetime) and value.utcoffset() is not None


def parse_utc(value, code='BACKUP_TIME_INVALID'):
    _require(_matches(UTC, value), code)
    text = value.replace('Z', '+00:00')
    # .NET writes seven fractional digits; Python keeps microseconds.
    text = re.sub(r'(\.[0-9]{6})[0-9]', r'\1', text)
    return datetime.fromisoformat(text).astimezone(timezone.utc)


@dataclass(frozen=True)
class BackupStore:
    account_id: str
    region: str
    bucket: str
    prefix: str
    backup_key_arn: str
    text_key_arn: str
    database: str = 'demodb'
    max_bytes: int = 536870912
    retention_days: int = 7

    def __post_init__(self):
        key = rf'arn:aws:kms:{re.escape(self.region)}:{self.account_id}:key/[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}'
        _require(_matches(r'[0-9]{12}', self.account_id) and _matches(r'[a-z]{2}(?:-[a-z]+)+-[0-9]', self.region) and
                 _matches(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', self.bucket) and '..' not in self.bucket and
                 _matches(r'[a-z0-9][a-z0-9/_-]{1,120}', self.prefix) and '//' not in self.prefix and
                 not self.prefix.endswith('/') and _matches(key, self.backup_key_arn) and
                 _matches(key, self.text_key_arn) and _matches(r'[A-Za-z][A-Za-z0-9_]{0,63}', self.database) and
                 type(self.max_bytes) is int and 1048576 <= self.max_bytes <= 1073741824 and
                 type(self.retention_days) is int and 2 <= self.retention_days <= 30, 'INVALID_BACKUP_STORE_BINDING')

    @classmethod
    def from_config(cls, account_id, region, config, retention_days):
        """Bind the exact public producer configuration admitted by its hash."""
        _require(isinstance(config, dict), 'INVALID_BACKUP_STORE_BINDING')
        return cls(account_id, region, config.get('Bucket'), config.get('Prefix'), config.get('BackupKeyArn'),
                   config.get('TextKeyArn'), config.get('Database'), config.get('MaxBackupBytes', 536870912),
                   retention_days)

    def runs(self):
        return self.prefix + '/runs/'

    def manifest_key(self, run_id):
        return f'{self.runs()}{run_id}/manifest.json'

    def backup_key(self, run_id):
        return f'{self.runs()}{run_id}/database.bak'

    def run_id(self, manifest_key):
        match = re.fullmatch(re.escape(self.runs()) + r'([0-9a-f]{32})/manifest\.json', manifest_key or '')
        _require(match is not None, 'BACKUP_MANIFEST_SCOPE')
        return match[1]


@dataclass(frozen=True)
class WriterLineage:
    """Coordinator-recorded writer whose backups may be admitted."""

    generation: int
    instance_id: str
    provisioning_id: str
    data_volume_id: str
    activated_at: datetime
    deactivated_at: datetime | None = None

    def __post_init__(self):
        _require(type(self.generation) is int and self.generation > 0 and
                 _matches(r'i-[0-9a-f]{17}', self.instance_id) and
                 _matches(r'[A-Za-z0-9._-]{1,128}', self.provisioning_id) and
                 _matches(r'vol-[0-9a-f]{17}', self.data_volume_id), 'INVALID_BACKUP_WRITER_LINEAGE')
        _require(_aware(self.activated_at) and (self.deactivated_at is None or
                 (_aware(self.deactivated_at) and self.deactivated_at > self.activated_at)),
                 'INVALID_BACKUP_WRITER_WINDOW')


@dataclass(frozen=True)
class RecoveryBackup:
    run_id: str
    manifest_key: str
    manifest_version: str
    backup_key: str
    backup_version: str
    sha256: str
    bytes: int
    started_at: datetime
    completed_at: datetime
    age_seconds: int
    generation: int
    sql_version: str


def _code(error):
    response = getattr(error, 'response', None) or {}
    return str(response.get('Error', {}).get('Code') or '')


def _call(method, **arguments):
    try:
        return method(**arguments)
    except Exception as error:
        code = _code(error)
        if code in MISSING:
            raise BackupRejected('BACKUP_VERSION_NOT_AVAILABLE') from None
        if code.startswith('KMS.'):
            raise BackupRejected('BACKUP_KMS_UNAVAILABLE') from None
        if code == 'AccessDenied':
            raise BackupRejected('BACKUP_READ_DENIED') from None
        raise


def _encrypted(response, store, version, code):
    _require(response.get('ServerSideEncryption') == 'aws:kms' and
             response.get('SSEKMSKeyId') == store.backup_key_arn, 'BACKUP_ENCRYPTION_MISMATCH')
    _require(response.get('VersionId') == version, code)


def _unique_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, 'BACKUP_MANIFEST_DUPLICATE_FIELD')
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, UnicodeDecodeError):
        raise BackupRejected('BACKUP_MANIFEST_INVALID') from None


def _run_versions(s3, store, run_id):
    """Both run objects must be current, single versions with no delete marker."""
    prefix = f'{store.runs()}{run_id}/'
    listing = _call(s3.list_object_versions, Bucket=store.bucket, Prefix=prefix, MaxKeys=10,
                    ExpectedBucketOwner=store.account_id)
    _require(not listing.get('IsTruncated') and not listing.get('DeleteMarkers'), 'BACKUP_NOT_CURRENT')
    versions = {}
    for item in listing.get('Versions', []):
        name = item.get('Key', '')[len(prefix):] if item.get('Key', '').startswith(prefix) else None
        _require(name in ('manifest.json', 'database.bak'), 'UNEXPECTED_BACKUP_OBJECT')
        _require(name not in versions and item.get('IsLatest') is True and
                 _matches(VERSION, item.get('VersionId')) and item['VersionId'] != 'null', 'BACKUP_NOT_CURRENT')
        versions[name] = item
    _require(set(versions) == {'manifest.json', 'database.bak'}, 'BACKUP_NOT_PUBLISHED')
    return versions


def _manifest(s3, store, key, version):
    response = _call(s3.get_object, Bucket=store.bucket, Key=key, VersionId=version,
                     ExpectedBucketOwner=store.account_id)
    try:
        _encrypted(response, store, version, 'BACKUP_MANIFEST_VERSION_MISMATCH')
        length = response.get('ContentLength')
        _require(type(length) is int and 0 < length <= MANIFEST_LIMIT, 'BACKUP_MANIFEST_SIZE')
        raw = response['Body'].read(MANIFEST_LIMIT + 1)
        _require(len(raw) == length, 'BACKUP_MANIFEST_SIZE')
    finally:
        response['Body'].close()
    return _unique_json(raw)


def validate_manifest(manifest, store, run_id):
    """Check the producer receipt fields without trusting S3 listing metadata."""
    _require(isinstance(manifest, dict) and set(manifest) == MANIFEST_FIELDS and
             type(manifest['SchemaVersion']) is int and manifest['SchemaVersion'] == 2, 'BACKUP_MANIFEST_SCHEMA')
    _require(manifest['Id'] == run_id and manifest['Database'] == store.database, 'BACKUP_RUN_OR_DATABASE_MISMATCH')
    _require(manifest['BackupKey'] == store.backup_key(run_id), 'BACKUP_SCOPE')
    _require(manifest['TextKeyArn'] == store.text_key_arn and manifest['NativeChecksumVerified'] is True and
             _matches(r'16\.[0-9.]{1,28}', manifest['SqlVersion']), 'BACKUP_PRODUCER_RECEIPT_UNVERIFIED')
    _require(type(manifest['Length']) is int and 0 < manifest['Length'] <= store.max_bytes, 'BACKUP_SIZE_BOUND')
    _require(_matches(r'[0-9a-f]{64}', manifest['Sha256']) and _matches(VERSION, manifest['BackupVersion']) and
             manifest['BackupVersion'] != 'null', 'BACKUP_IDENTITY')
    writer = manifest['Writer']
    _require(isinstance(writer, dict) and set(writer) == WRITER_FIELDS and type(writer['Generation']) is int,
             'BACKUP_WRITER_LINEAGE_MISSING')
    return writer


def read_recovery_backup(s3, store, source, manifest_key, manifest_version, *, now, max_age=DEFAULT_MAX_AGE):
    """Revalidate one exact manifest version and its backup version before a recovery effect."""
    _require(_aware(now) and isinstance(max_age, timedelta) and max_age > timedelta(0) and
             max_age <= timedelta(days=store.retention_days) - MIN_RETENTION_MARGIN, 'INVALID_BACKUP_FRESHNESS_RULE')
    _require(s3.meta.region_name == store.region, 'FOREIGN_BACKUP_REGION')
    run_id = store.run_id(manifest_key)
    _require(_matches(VERSION, manifest_version) and manifest_version != 'null', 'EXACT_BACKUP_VERSION_REQUIRED')
    versions = _run_versions(s3, store, run_id)
    _require(versions['manifest.json']['VersionId'] == manifest_version, 'BACKUP_MANIFEST_NOT_CURRENT')
    manifest = _manifest(s3, store, manifest_key, manifest_version)
    writer = validate_manifest(manifest, store, run_id)
    _require((writer['Generation'], writer['InstanceId'], writer['ProvisioningId'], writer['DataVolumeId']) ==
             (source.generation, source.instance_id, source.provisioning_id, source.data_volume_id) and
             parse_utc(writer['ActivatedUtc'], 'BACKUP_WRITER_LINEAGE_MISMATCH') == source.activated_at,
             'BACKUP_WRITER_LINEAGE_MISMATCH')
    started, completed = parse_utc(manifest['StartedUtc']), parse_utc(manifest['CompletedUtc'])
    _require(started <= completed <= now + timedelta(minutes=5), 'BACKUP_TIME_INVALID')
    _require(source.activated_at <= started <= now and
             (source.deactivated_at is None or started < source.deactivated_at), 'BACKUP_OUTSIDE_WRITER_WINDOW')
    age = now - started
    _require(age <= max_age, 'BACKUP_TOO_OLD')
    backup = versions['database.bak']
    _require(backup['VersionId'] == manifest['BackupVersion'], 'BACKUP_VERSION_NOT_CURRENT')
    _require(backup.get('Size') == manifest['Length'], 'BACKUP_LENGTH_MISMATCH')
    head = _call(s3.head_object, Bucket=store.bucket, Key=manifest['BackupKey'], VersionId=manifest['BackupVersion'],
                 ChecksumMode='ENABLED', ExpectedBucketOwner=store.account_id)
    _encrypted(head, store, manifest['BackupVersion'], 'BACKUP_VERSION_NOT_CURRENT')
    _require(head.get('ContentLength') == manifest['Length'], 'BACKUP_LENGTH_MISMATCH')
    # The producer sends the full-object SHA-256 with a single PUT; S3 stores and checks it.
    expected = base64.b64encode(bytes.fromhex(manifest['Sha256'])).decode()
    _require(head.get('ChecksumSHA256') == expected and head.get('ChecksumType', 'FULL_OBJECT') == 'FULL_OBJECT',
             'BACKUP_CHECKSUM_MISMATCH')
    return RecoveryBackup(run_id, manifest_key, manifest_version, manifest['BackupKey'], manifest['BackupVersion'],
                          manifest['Sha256'], manifest['Length'], started, completed, int(age.total_seconds()),
                          writer['Generation'], manifest['SqlVersion'])


def list_backup_runs(s3, store):
    """Return every run's versions and delete markers, consuming all pages or failing."""
    _require(s3.meta.region_name == store.region, 'FOREIGN_BACKUP_REGION')
    runs, count = {}, 0
    pages = s3.get_paginator('list_object_versions').paginate(
        Bucket=store.bucket, Prefix=store.runs(), ExpectedBucketOwner=store.account_id)
    for page in pages:
        for kind in ('Versions', 'DeleteMarkers'):
            for item in page.get(kind, []):
                count += 1
                _require(count <= INVENTORY_LIMIT, 'BACKUP_INVENTORY_BOUND_EXCEEDED')
                match = re.fullmatch(re.escape(store.runs()) + r'([0-9a-f]{32})/(manifest\.json|database\.bak)',
                                     item.get('Key', ''))
                run = runs.setdefault(match[1] if match else item.get('Key', ''), [])
                run.append(dict(item, Kind=kind, Name=match[2] if match else None))
    return runs


def discover_recovery_backups(s3, store, source, *, now, max_age=DEFAULT_MAX_AGE):
    """Return (eligible newest first, rejected by run) for one admitted writer generation.

    Listing metadata only narrows the candidates. Each eligible point is read
    again at its exact versions with `read_recovery_backup`.
    """
    _require(_aware(now), 'INVALID_BACKUP_FRESHNESS_RULE')
    eligible, rejected = [], {}
    for run_id, items in list_backup_runs(s3, store).items():
        manifests = [item for item in items if item['Name'] == 'manifest.json' and item['Kind'] == 'Versions'
                     and item.get('IsLatest') is True]
        if any(item['Name'] is None for item in items):
            rejected[run_id] = 'UNEXPECTED_BACKUP_OBJECT'
            continue
        if len(manifests) != 1:
            rejected[run_id] = 'BACKUP_NOT_PUBLISHED'
            continue
        modified = manifests[0].get('LastModified')
        # Upload completion follows the backup start, so this bound never hides a fresher point.
        if not _aware(modified) or modified < now - max_age:
            rejected[run_id] = 'BACKUP_TOO_OLD'
            continue
        if modified < source.activated_at:
            rejected[run_id] = 'BACKUP_OUTSIDE_WRITER_WINDOW'
            continue
        try:
            eligible.append(read_recovery_backup(s3, store, source, manifests[0]['Key'], manifests[0]['VersionId'],
                                                 now=now, max_age=max_age))
        except BackupRejected as error:
            rejected[run_id] = str(error)
    eligible.sort(key=lambda point: (point.started_at, point.run_id), reverse=True)
    return eligible, rejected
