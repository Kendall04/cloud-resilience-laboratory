from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import unittest

import ebs_snapshots as ebs

ACCOUNT = '111122223333'
REGION = 'us-east-1'
POLICY = ebs.Policy(ACCOUNT, REGION, 'policy-' + 'a' * 17)
VOLUME = 'vol-' + 'b' * 17
SNAPSHOT = 'snap-' + 'c' * 17
KEY = f'arn:aws:kms:{REGION}:{ACCOUNT}:key/00000000-0000-0000-0000-000000000001'
NOW = datetime(2026, 11, 26, 14, tzinfo=timezone.utc)
SOURCE = ebs.WriterVolume(VOLUME, 7, KEY, NOW - timedelta(hours=8))


def point(tags=None, **fields):
    tags = {
        **ebs.SOURCE_TAGS,
        **ebs.active_volume_tags(SOURCE.generation),
        ebs.POLICY_TAG: POLICY.policy_id,
        ebs.SCHEDULE_TAG: ebs.SCHEDULE_NAME,
        ebs.MARKER_TAG: ebs.MARKER_VALUE,
        **(tags or {}),
    }
    return dict({
        'SnapshotId': SNAPSHOT, 'OwnerId': ACCOUNT, 'VolumeId': VOLUME, 'State': 'completed',
        'StorageTier': 'standard', 'StartTime': NOW - timedelta(hours=2), 'VolumeSize': 20,
        'Encrypted': True, 'KmsKeyId': KEY, 'Tags': [{'Key': k, 'Value': v} for k, v in tags.items()],
    }, **fields)


class Ec2:
    def __init__(self, pages=(), exact=(), region=REGION):
        self.meta = SimpleNamespace(region_name=region)
        self.pages, self.exact = pages, exact
        self.requests = []

    def get_paginator(self, operation):
        if operation != 'describe_snapshots':
            raise AssertionError(operation)
        return self

    def paginate(self, **request):
        self.requests.append(request)
        for page in self.pages:
            if isinstance(page, Exception):
                raise page
            yield {'Snapshots': page}

    def describe_snapshots(self, **request):
        self.requests.append(request)
        return {'Snapshots': self.exact}


class AdmissionTests(unittest.TestCase):
    def test_coordinator_tags_are_only_selector_and_writer_generation(self):
        self.assertEqual(ebs.active_volume_tags(7), {
            'SqlSnapshotTarget': 'dev-active-sql-data', 'SqlWriterGeneration': '7',
        })
        for generation in (0, -1, True, '7'):
            with self.subTest(generation=generation), self.assertRaises(ebs.SnapshotRejected):
                ebs.active_volume_tags(generation)

    def test_provenance_role_and_generation_are_exact(self):
        cases = [
            (point(OwnerId='999999999999'), 'FOREIGN_SNAPSHOT_OWNER'),
            (point({ebs.POLICY_TAG: 'policy-' + 'd' * 17}), 'FOREIGN_SNAPSHOT_POLICY'),
            (point({ebs.SCHEDULE_TAG: 'another-schedule'}), 'FOREIGN_SNAPSHOT_SCHEDULE'),
            (point({ebs.MARKER_TAG: 'another-marker'}), 'FOREIGN_SNAPSHOT_SCHEDULE'),
            (point({'Environment': 'prod'}), 'FOREIGN_SNAPSHOT_ENVIRONMENT_OR_ROLE'),
            (point({'Role': 'root-ebs'}), 'FOREIGN_SNAPSHOT_ENVIRONMENT_OR_ROLE'),
            (point(VolumeId='vol-' + 'd' * 17), 'FOREIGN_SNAPSHOT_VOLUME'),
            (point({ebs.GENERATION_TAG: '6'}), 'FOREIGN_SNAPSHOT_GENERATION'),
            (point({ebs.TARGET_TAG: 'isolated'}), 'FOREIGN_SNAPSHOT_GENERATION'),
        ]
        for snapshot, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(ebs.SnapshotRejected, code):
                ebs.validate_recovery_snapshot(snapshot, POLICY, SOURCE, now=NOW)
        snapshot = point()
        snapshot['Tags'].append({'Key': ebs.POLICY_TAG, 'Value': POLICY.policy_id})
        with self.assertRaisesRegex(ebs.SnapshotRejected, 'INVALID_SNAPSHOT_TAGS'):
            ebs.validate_recovery_snapshot(snapshot, POLICY, SOURCE, now=NOW)

    def test_rejects_unusable_state_copy_region_and_encryption(self):
        for fields in ({'State': 'pending'}, {'State': 'error'}, {'StorageTier': 'archive'},
                       {'TransferType': 'time-based'}, {'OutpostArn': 'outpost'},
                       {'AvailabilityZone': 'us-east-1-bos-1a'}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ebs.SnapshotRejected, 'SNAPSHOT_NOT_READY'):
                ebs.validate_recovery_snapshot(point(**fields), POLICY, SOURCE, now=NOW)
        foreign = KEY.replace(REGION, 'us-west-2')
        for snapshot, source in ((point(Encrypted=False), SOURCE), (point(KmsKeyId=foreign), SOURCE),
                                 (point(KmsKeyId=foreign), replace(SOURCE, kms_key_arn=foreign))):
            with self.subTest(snapshot=snapshot), self.assertRaisesRegex(ebs.SnapshotRejected, 'ENCRYPTION_MISMATCH'):
                ebs.validate_recovery_snapshot(snapshot, POLICY, source, now=NOW)

    def test_admits_the_standard_transfer_type_that_ec2_reports_on_dlm_snapshots(self):
        # Observed in AWS on 2026-11-29: a completed DLM snapshot (not a copy) carries TransferType 'standard'.
        candidate = ebs.validate_recovery_snapshot(point(TransferType='standard'), POLICY, SOURCE, now=NOW)
        self.assertEqual(SOURCE.volume_id, candidate.source_volume_id)

    def test_freshness_and_time_boundaries_are_inclusive_only_at_start(self):
        started = NOW - timedelta(hours=4)
        candidate = ebs.validate_recovery_snapshot(point(StartTime=started), POLICY, SOURCE, now=NOW)
        self.assertEqual((candidate.started_at, candidate.age_seconds, candidate.volume_size_gib),
                         (started, 14400, 20))
        snapshot = point(StartTime=started - timedelta(seconds=1))
        with self.assertRaisesRegex(ebs.SnapshotRejected, 'SNAPSHOT_TOO_OLD'):
            ebs.validate_recovery_snapshot(snapshot, POLICY, SOURCE, now=NOW)
        self.assertEqual(SNAPSHOT, ebs.validate_recovery_snapshot(
            snapshot, POLICY, SOURCE, now=NOW, max_age=timedelta(hours=5)).snapshot_id)
        for timestamp in (SOURCE.activated_at - timedelta(seconds=1), NOW + timedelta(seconds=1),
                          NOW.replace(tzinfo=None), None):
            with self.subTest(timestamp=timestamp), self.assertRaisesRegex(ebs.SnapshotRejected, 'OUTSIDE_WRITER_WINDOW'):
                ebs.validate_recovery_snapshot(point(StartTime=timestamp), POLICY, SOURCE, now=NOW)
        with self.assertRaisesRegex(ebs.SnapshotRejected, 'OUTSIDE_WRITER_WINDOW'):
            ebs.validate_recovery_snapshot(point(), POLICY,
                                           replace(SOURCE, deactivated_at=point()['StartTime']), now=NOW)


class InventoryTests(unittest.TestCase):
    def test_paginates_and_orders_only_the_authorized_generation(self):
        newest = 'snap-' + 'd' * 17
        pending = 'snap-' + 'e' * 17
        ec2 = Ec2([[point(), point(SnapshotId=pending, State='pending')],
                   [point(SnapshotId=newest, StartTime=NOW - timedelta(hours=1))]])
        eligible, rejected = ebs.discover_recovery_snapshots(ec2, POLICY, SOURCE, now=NOW)
        self.assertEqual([p.snapshot_id for p in eligible], [newest, SNAPSHOT])
        self.assertEqual(rejected, {pending: 'SNAPSHOT_NOT_READY'})
        self.assertEqual(ec2.requests, [{
            'OwnerIds': [ACCOUNT],
            'Filters': [{'Name': 'tag:' + ebs.POLICY_TAG, 'Values': [POLICY.policy_id]},
                        {'Name': 'volume-id', 'Values': [VOLUME]}],
        }])

    def test_teardown_includes_old_schedules_and_all_states(self):
        leftovers = [point({ebs.SCHEDULE_TAG: 'old'}, State='pending')]
        ec2 = Ec2([leftovers])
        self.assertEqual(list(ebs.list_policy_snapshots(ec2, POLICY)), leftovers)
        self.assertEqual(len(ec2.requests[0]['Filters']), 1)

    def test_ambiguity_foreign_region_and_partial_reads_never_mean_empty(self):
        for client, code in ((Ec2([[point()], [point()]]), 'AMBIGUOUS_SNAPSHOT_INVENTORY'),
                             (Ec2(region='us-west-2'), 'FOREIGN_SNAPSHOT_REGION')):
            with self.assertRaisesRegex(ebs.SnapshotRejected, code):
                ebs.discover_recovery_snapshots(client, POLICY, SOURCE, now=NOW)
        with self.assertRaisesRegex(PermissionError, 'read denied'):
            ebs.discover_recovery_snapshots(Ec2([[point()], PermissionError('read denied')]),
                                            POLICY, SOURCE, now=NOW)

    def test_exact_readback_rechecks_freshness_and_identity(self):
        client = Ec2(exact=[point()])
        self.assertEqual(ebs.read_recovery_snapshot(client, POLICY, SOURCE, SNAPSHOT, now=NOW).snapshot_id,
                         SNAPSHOT)
        self.assertEqual(client.requests, [{'OwnerIds': [ACCOUNT], 'SnapshotIds': [SNAPSHOT]}])
        with self.assertRaisesRegex(ebs.SnapshotRejected, 'SNAPSHOT_TOO_OLD'):
            ebs.read_recovery_snapshot(client, POLICY, SOURCE, SNAPSHOT, now=NOW + timedelta(hours=3))
        for response in ([], [point(), point()], [point(SnapshotId='snap-' + 'd' * 17)]):
            with self.subTest(response=response), self.assertRaisesRegex(ebs.SnapshotRejected, 'ID_NOT_CONFIRMED'):
                ebs.read_recovery_snapshot(Ec2(exact=response), POLICY, SOURCE, SNAPSHOT, now=NOW)


class PolicySourceTests(unittest.TestCase):
    def test_dlm_selector_and_role_match_the_recovery_contract(self):
        root = Path(__file__).resolve().parents[3] / 'terraform/infra/security'
        policy = (root / 'sql-snapshot-policy.tf').read_text(encoding='utf-8')
        role = (root / 'sql-snapshot-role.tf').read_text(encoding='utf-8')
        self.assertIn(f'{{ {ebs.TARGET_TAG} = "{ebs.TARGET_VALUE}" }}', policy)
        self.assertIn(f'{{ {ebs.MARKER_TAG} = "{ebs.MARKER_VALUE}" }}', policy)
        self.assertIn(f'"{ebs.SCHEDULE_NAME}"', policy)
        self.assertIn('resource_types = ["VOLUME"]', policy)
        self.assertIn('copy_tags   = true', policy)
        self.assertIn('interval_unit = "DAYS"', policy)
        self.assertNotIn('fast_restore_rule', policy)
        self.assertNotIn('archive_rule', policy)
        self.assertNotIn('cross_region_copy_rule', policy)
        self.assertIn('"aws:ResourceTag/Role"', role)
        self.assertIn('"sql-data"', role)
        self.assertIn(f'"aws:ResourceTag/{ebs.GENERATION_TAG}"', role)
        self.assertNotIn('ec2:CreateSnapshots"', role)
        self.assertNotIn('ec2:DeleteVolume', role)
