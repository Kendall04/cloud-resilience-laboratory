import base64
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from types import SimpleNamespace
import unittest

from sql_backups import (BackupRejected, BackupStore, WriterLineage, discover_recovery_backups, parse_utc,
                         read_recovery_backup)

ACCOUNT = '341936017254'
BACKUP_KEY = f'arn:aws:kms:us-east-1:{ACCOUNT}:key/11111111-1111-1111-1111-111111111111'
TEXT_KEY = f'arn:aws:kms:us-east-1:{ACCOUNT}:key/22222222-2222-2222-2222-222222222222'
STORE = BackupStore(ACCOUNT, 'us-east-1', 'sql-fixture', 'lab/sql', BACKUP_KEY, TEXT_KEY)
NOW = datetime(2026, 11, 27, 15, 0, tzinfo=timezone.utc)
WRITER = WriterLineage(4, 'i-' + '1' * 17, 'bootstrap-original', 'vol-' + '3' * 17,
                       datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc))


class AwsError(Exception):
    def __init__(self, code):
        self.response = {'Error': {'Code': code}}


def lineage(writer=WRITER):
    return {'Generation': writer.generation, 'InstanceId': writer.instance_id,
            'ProvisioningId': writer.provisioning_id, 'DataVolumeId': writer.data_volume_id,
            'ActivatedUtc': writer.activated_at.isoformat().replace('+00:00', 'Z')}


class FakeS3:
    meta = SimpleNamespace(region_name='us-east-1')

    def __init__(self):
        self.objects = {}
        self.markers = {}
        self.errors = {}
        self.calls = []

    def publish(self, started, *, run=None, body=b'synthetic-backup', writer=WRITER, **changes):
        run = run or hashlib.md5(started.isoformat().encode()).hexdigest()
        base = f'{STORE.runs()}{run}/'
        backup_version = 'backup-' + run[:8]
        self.objects[base + 'database.bak'] = [{'VersionId': backup_version, 'Body': body,
            'Checksum': base64.b64encode(hashlib.sha256(body).digest()).decode(), 'Modified': started}]
        manifest = {'SchemaVersion': 2, 'Id': run, 'Database': 'demodb',
                    'StartedUtc': started.isoformat(), 'CompletedUtc': (started + timedelta(minutes=1)).isoformat(),
                    'SqlVersion': '16.0.4305.5', 'RecoveryModel': 'FULL', 'Length': len(body),
                    'Sha256': hashlib.sha256(body).hexdigest(), 'NativeChecksumVerified': True,
                    'TextKeyArn': TEXT_KEY, 'BackupKey': base + 'database.bak', 'BackupVersion': backup_version,
                    'Writer': lineage(writer)}
        manifest.update(changes)
        raw = json.dumps(manifest).encode()
        self.objects[base + 'manifest.json'] = [{'VersionId': 'manifest-' + run[:8], 'Body': raw, 'Checksum': None,
                                                'Modified': started + timedelta(minutes=2)}]
        return base + 'manifest.json', 'manifest-' + run[:8]

    def _fail(self, name, key):
        self.calls.append((name, key))
        error = self.errors.get((name, key)) or self.errors.get(name)
        if error:
            raise AwsError(error)

    def _version(self, key, version):
        for item in self.objects.get(key, []):
            if item['VersionId'] == version:
                return item
        raise AwsError('NoSuchVersion')

    def list_object_versions(self, Bucket, Prefix, ExpectedBucketOwner, MaxKeys=1000, KeyMarker=None):
        assert (Bucket, ExpectedBucketOwner) == (STORE.bucket, ACCOUNT)
        self._fail('list_object_versions', Prefix)
        versions = [{'Key': key, 'VersionId': item['VersionId'], 'IsLatest': index == len(items) - 1
                     and key not in self.markers, 'Size': len(item['Body']), 'LastModified': item['Modified']}
                    for key, items in sorted(self.objects.items()) if key.startswith(Prefix)
                    for index, item in enumerate(items)]
        markers = [{'Key': key, 'VersionId': 'marker', 'IsLatest': True} for key in sorted(self.markers)
                   if key.startswith(Prefix)]
        return {'Versions': versions, 'DeleteMarkers': markers, 'IsTruncated': False}

    def get_paginator(self, name):
        assert name == 'list_object_versions'
        return SimpleNamespace(paginate=lambda **args: [self.list_object_versions(**args)])

    def get_object(self, Bucket, Key, VersionId, ExpectedBucketOwner):
        assert (Bucket, ExpectedBucketOwner) == (STORE.bucket, ACCOUNT)
        self._fail('get_object', Key)
        item = self._version(Key, VersionId)
        return {'VersionId': VersionId, 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': BACKUP_KEY,
                'ContentLength': len(item['Body']), 'Body': io.BytesIO(item['Body'])}

    def head_object(self, Bucket, Key, VersionId, ChecksumMode, ExpectedBucketOwner):
        assert (Bucket, ChecksumMode, ExpectedBucketOwner) == (STORE.bucket, 'ENABLED', ACCOUNT)
        self._fail('head_object', Key)
        item = self._version(Key, VersionId)
        return {'VersionId': VersionId, 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': BACKUP_KEY,
                'ContentLength': len(item['Body']), 'ChecksumSHA256': item['Checksum'], 'ChecksumType': 'FULL_OBJECT'}


class SqlBackupSelectionTests(unittest.TestCase):
    def setUp(self):
        self.s3 = FakeS3()

    def read(self, key, version, **kwargs):
        return read_recovery_backup(self.s3, STORE, WRITER, key, version, now=NOW, **kwargs)

    def test_exact_versions_lineage_checksum_and_age_are_admitted_without_downloading(self):
        key, version = self.s3.publish(datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc))
        point = self.read(key, version)
        self.assertEqual((version, 3600, 4, len(b'synthetic-backup')),
                         (point.manifest_version, point.age_seconds, point.generation, point.bytes))
        self.assertEqual(hashlib.sha256(b'synthetic-backup').hexdigest(), point.sha256)
        self.assertNotIn(('get_object', point.backup_key), self.s3.calls)

    def test_dotnet_seven_digit_timestamps_parse(self):
        self.assertEqual(datetime(2026, 10, 23, 4, 41, 29, 562733, tzinfo=timezone.utc),
                         parse_utc('2026-10-23T04:41:29.5627332+00:00'))

    def test_another_generation_or_writer_is_rejected(self):
        key, version = self.s3.publish(datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc))
        for changed in (dict(generation=3), dict(instance_id='i-' + '9' * 17), dict(data_volume_id='vol-' + '9' * 17),
                        dict(provisioning_id='other'), dict(activated_at=datetime(2026, 11, 27, 11, tzinfo=timezone.utc))):
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(BackupRejected, 'BACKUP_WRITER_LINEAGE_MISMATCH'):
                    read_recovery_backup(self.s3, STORE, replace(WRITER, **changed), key, version, now=NOW)

    def test_points_outside_the_window_or_too_old_are_rejected(self):
        early = datetime(2026, 11, 27, 11, 30, tzinfo=timezone.utc)
        key, version = self.s3.publish(early)
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_OUTSIDE_WRITER_WINDOW'):
            self.read(key, version)
        key, version = self.s3.publish(datetime(2026, 11, 27, 12, 30, tzinfo=timezone.utc))
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_TOO_OLD'):
            self.read(key, version, max_age=timedelta(hours=2))
        cutoff = replace(WRITER, deactivated_at=datetime(2026, 11, 27, 12, 15, tzinfo=timezone.utc))
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_OUTSIDE_WRITER_WINDOW'):
            read_recovery_backup(self.s3, STORE, cutoff, key, version, now=NOW)
        with self.assertRaisesRegex(BackupRejected, 'INVALID_BACKUP_FRESHNESS_RULE'):
            self.read(key, version, max_age=timedelta(days=6, seconds=1))

    def test_absent_superseded_or_deleted_versions_are_never_substituted(self):
        started = datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc)
        key, version = self.s3.publish(started)
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_MANIFEST_NOT_CURRENT'):
            self.read(key, 'manifest-other')
        backup = key.replace('manifest.json', 'database.bak')
        self.s3.markers[backup] = True
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_NOT_CURRENT'):
            self.read(key, version)
        del self.s3.markers[backup]
        self.s3.objects[backup].append(dict(self.s3.objects[backup][0], VersionId='replacement'))
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_NOT_CURRENT'):
            self.read(key, version)
        self.s3.objects[backup].pop()
        del self.s3.objects[backup]
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_NOT_PUBLISHED'):
            self.read(key, version)
        self.s3.objects[backup.replace('database.bak', 'extra.bin')] = []
        with self.assertRaisesRegex(BackupRejected, 'UNEXPECTED_BACKUP_OBJECT'):
            self.s3.objects[backup.replace('database.bak', 'extra.bin')].append(
                {'VersionId': 'x', 'Body': b'x', 'Checksum': None, 'Modified': started})
            self.read(key, version)

    def test_manifest_integrity_and_scope_failures_are_typed(self):
        started = datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc)
        cases = [({'SchemaVersion': 1}, 'BACKUP_MANIFEST_SCHEMA'),
                 ({'Writer': None}, 'BACKUP_WRITER_LINEAGE_MISSING'),
                 ({'Database': 'other'}, 'BACKUP_RUN_OR_DATABASE_MISMATCH'),
                 ({'TextKeyArn': BACKUP_KEY}, 'BACKUP_PRODUCER_RECEIPT_UNVERIFIED'),
                 ({'NativeChecksumVerified': False}, 'BACKUP_PRODUCER_RECEIPT_UNVERIFIED'),
                 ({'Length': 999}, 'BACKUP_LENGTH_MISMATCH'),
                 ({'Sha256': '0' * 64}, 'BACKUP_CHECKSUM_MISMATCH'),
                 ({'BackupVersion': 'null'}, 'BACKUP_IDENTITY'),
                 ({'CompletedUtc': '2026-11-27T13:00:00Z'}, 'BACKUP_TIME_INVALID')]
        for changes, code in cases:
            with self.subTest(code=code):
                self.setUp()
                key, version = self.s3.publish(started, **changes)
                with self.assertRaisesRegex(BackupRejected, code):
                    self.read(key, version)
        with self.assertRaisesRegex(BackupRejected, 'BACKUP_MANIFEST_SCOPE'):
            self.read('lab/other/runs/' + 'a' * 32 + '/manifest.json', 'v')

    def test_kms_denial_and_missing_versions_are_rejections_and_transport_errors_propagate(self):
        key, version = self.s3.publish(datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc))
        for error, code in (('KMS.DisabledException', 'BACKUP_KMS_UNAVAILABLE'),
                            ('AccessDenied', 'BACKUP_READ_DENIED'), ('NoSuchVersion', 'BACKUP_VERSION_NOT_AVAILABLE')):
            with self.subTest(error=error):
                self.s3.errors = {'get_object': error}
                with self.assertRaisesRegex(BackupRejected, code):
                    self.read(key, version)
        self.s3.errors = {'head_object': 'SlowDown'}
        with self.assertRaises(AwsError):
            self.read(key, version)

    def test_discovery_returns_eligible_newest_first_and_reasons(self):
        newest = self.s3.publish(datetime(2026, 11, 27, 14, 30, tzinfo=timezone.utc))
        older = self.s3.publish(datetime(2026, 11, 27, 13, 0, tzinfo=timezone.utc))
        stale = self.s3.publish(datetime(2026, 11, 27, 9, 0, tzinfo=timezone.utc))
        foreign = self.s3.publish(datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc),
                                  writer=replace(WRITER, generation=5))
        unpublished = self.s3.publish(datetime(2026, 11, 27, 14, 45, tzinfo=timezone.utc))
        del self.s3.objects[unpublished[0]]
        eligible, rejected = discover_recovery_backups(self.s3, STORE, WRITER, now=NOW)
        self.assertEqual([newest[1], older[1]], [point.manifest_version for point in eligible])
        run = lambda key: key.split('/')[-2]
        self.assertEqual({run(stale[0]): 'BACKUP_TOO_OLD', run(foreign[0]): 'BACKUP_WRITER_LINEAGE_MISMATCH',
                          run(unpublished[0]): 'BACKUP_NOT_PUBLISHED'}, rejected)

    def test_store_binding_is_validated(self):
        with self.assertRaisesRegex(BackupRejected, 'INVALID_BACKUP_STORE_BINDING'):
            replace(STORE, prefix='lab/sql/')
        with self.assertRaisesRegex(BackupRejected, 'INVALID_BACKUP_STORE_BINDING'):
            BackupStore.from_config(ACCOUNT, 'us-east-1', {'Bucket': 'b'}, 7)
        config = {'Bucket': 'sql-fixture', 'Prefix': 'lab/sql', 'BackupKeyArn': BACKUP_KEY, 'TextKeyArn': TEXT_KEY,
                  'Database': 'demodb'}
        self.assertEqual(STORE, BackupStore.from_config(ACCOUNT, 'us-east-1', deepcopy(config), 7))


if __name__ == '__main__':
    unittest.main()
