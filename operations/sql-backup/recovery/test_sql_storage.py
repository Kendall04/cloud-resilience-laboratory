import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sql_storage as storage

VOLUME = 'vol-' + 'a' * 17
FOREIGN = 'vol-' + 'b' * 17
ROOT = (Path('/'), '259:1', '/', ['rw'], 'ext4')
DISK = Path('/dev/nvme1n1')
NUMBER = '259:2'
OPERATION = 'recovery-001.try-1.prepare-volume'
CREATE_RESULT = {'operationId': OPERATION, 'volumeId': VOLUME, 'snapshotId': '',
                 'encrypted': True, 'volumeType': 'gp3'}


class MountTests(unittest.TestCase):
    def test_only_the_verified_xfs_mount_is_accepted(self):
        valid = (storage.MOUNT, NUMBER, '/', ['rw'], 'xfs')
        with patch.object(storage, 'mount_records', return_value=[ROOT, valid]):
            self.assertTrue(storage.inspect_mount(NUMBER))
        for invalid in (
            (storage.MOUNT, '259:3', '/', ['rw'], 'xfs'),
            (storage.MOUNT, NUMBER, '/', ['ro'], 'xfs'),
            (storage.MOUNT, NUMBER, '/subdir', ['rw'], 'xfs'),
            (storage.MOUNT, NUMBER, '/', ['rw'], 'ext4'),
            (Path('/wrong'), NUMBER, '/', ['rw'], 'xfs'),
        ):
            with self.subTest(invalid=invalid), patch.object(storage, 'mount_records', return_value=[ROOT, invalid]):
                with self.assertRaisesRegex(storage.StorageError, 'MOUNT_MISMATCH'):
                    storage.inspect_mount(NUMBER)
        nested = (storage.DATA, '259:3', '/', ['rw'], 'xfs')
        with patch.object(storage, 'mount_records', return_value=[ROOT, valid, nested]):
            with self.assertRaisesRegex(storage.StorageError, 'MOUNT_AMBIGUOUS'):
                storage.inspect_mount(NUMBER)

    def test_missing_mount_and_root_device_are_distinct(self):
        with patch.object(storage, 'mount_records', return_value=[ROOT]):
            self.assertFalse(storage.inspect_mount(NUMBER))
            with self.assertRaisesRegex(storage.StorageError, 'ROOT_EBS_DEVICE_DENIED'):
                storage.inspect_mount('259:1')
        with patch.object(storage, 'block_device', return_value=(DISK, NUMBER)), \
                patch.object(storage, 'inspect_mount', return_value=False):
            with self.assertRaisesRegex(storage.StorageError, 'MOUNT_REQUIRED'):
                storage.check({'volumeId': VOLUME, 'ready': True})

    def test_read_only_namespace_is_accepted_only_for_backup_verification(self):
        readonly = (storage.MOUNT, NUMBER, '/', ['ro'], 'xfs')
        with patch.object(storage, 'mount_records', return_value=[ROOT, readonly]):
            self.assertTrue(storage.inspect_mount(NUMBER, writable=False))
            with self.assertRaisesRegex(storage.StorageError, 'MOUNT_MISMATCH'):
                storage.inspect_mount(NUMBER)

    def test_device_matching_requires_the_ebs_serial_and_an_unpartitioned_disk(self):
        disk = {'name': str(DISK), 'type': 'disk', 'model': 'Amazon Elastic Block Store',
                'serial': VOLUME.replace('-', ''), 'maj:min': NUMBER, 'children': [{'type': 'part'}]}
        with patch.object(storage, 'command', return_value=json.dumps({'blockdevices': [disk]})):
            with self.assertRaisesRegex(storage.StorageError, 'NOT_VISIBLE'):
                storage.block_device(FOREIGN)
            with self.assertRaisesRegex(storage.StorageError, 'HAS_PARTITIONS_OR_HOLDERS'):
                storage.block_device(VOLUME)


class PrepareTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        config = Path(scratch.name) / 'config'

        def replace(target, **kwargs):
            replacement = patch.object(storage, target, **kwargs)
            self.addCleanup(replacement.stop)
            return replacement.start()

        replace('CONFIG', new=config)
        replace('BINDING', new=config / 'binding.json')
        replace('DATA', new=Path(scratch.name) / 'database')
        replace('owned_directory')
        replace('install_units')
        replace('block_device', return_value=(DISK, NUMBER))
        replace('inspect_mount', return_value=False)
        replace('mount_data')
        replace('check')
        self.command = replace('command', return_value='inactive')
        self.filesystem = replace('filesystem')
        self.enterContext(patch.object(storage.os, 'geteuid', return_value=0))

    def format_calls(self):
        return [call.args for call in self.command.call_args_list if call.args[0] == 'mkfs.xfs']

    def test_recovered_volume_without_xfs_never_formats(self):
        self.filesystem.return_value = None
        for source in ('original', 'snapshot'):
            with self.subTest(source=source), self.assertRaisesRegex(storage.StorageError, 'ALREADY_BE_XFS'):
                storage.prepare(VOLUME, source)
        self.assertEqual([], self.format_calls())
        storage.mount_data.assert_not_called()

    def test_ready_binding_remounts_after_reboot_only_while_sql_is_inactive(self):
        self.filesystem.return_value = 'xfs'
        storage.prepare(VOLUME, 'original')
        storage.mount_data.reset_mock()
        recorded = json.loads(storage.BINDING.read_bytes())
        with patch.object(storage, 'binding', return_value=recorded):
            self.command.return_value = 'active'
            with self.assertRaisesRegex(storage.StorageError, 'SQL_SERVICE_MUST_BE_INACTIVE'):
                storage.prepare(VOLUME, 'original')
            storage.mount_data.assert_not_called()
            self.command.return_value = 'inactive'
            storage.prepare(VOLUME, 'original')
        storage.mount_data.assert_called_once_with(recorded)
        self.assertEqual([], self.format_calls())

    def test_xfs_even_mislabeled_new_never_formats(self):
        self.filesystem.return_value = 'xfs'
        with self.assertRaisesRegex(storage.StorageError, 'NEW_VOLUME_ALREADY_HAS_SIGNATURE'):
            storage.prepare(VOLUME, 'new', OPERATION, CREATE_RESULT)
        self.assertEqual([], self.format_calls())
        self.assertFalse(storage.BINDING.exists())

    def test_new_assignment_requires_the_matching_empty_create_result(self):
        for result in (None, dict(CREATE_RESULT, snapshotId='snap-123'),
                       dict(CREATE_RESULT, volumeId=FOREIGN), dict(CREATE_RESULT, operationId='other'),
                       dict(CREATE_RESULT, encrypted=False)):
            with self.subTest(result=result), self.assertRaisesRegex(storage.StorageError, 'BLANK_VOLUME_CREATE_RESULT_REQUIRED'):
                storage.prepare(VOLUME, 'new', OPERATION, result)
        self.command.assert_not_called()

    def test_new_volume_formats_without_force_and_rejects_rebinding(self):
        self.filesystem.return_value = None
        with patch.object(storage.os, 'chown'), patch.object(storage.pwd, 'getpwnam'):
            storage.prepare(VOLUME, 'new', OPERATION, CREATE_RESULT)
        self.assertEqual([('mkfs.xfs', str(DISK))], self.format_calls())
        receipt = json.loads(storage.BINDING.read_text())
        self.assertTrue(receipt['ready'])
        with patch.object(storage, 'binding', return_value=receipt):
            storage.prepare(VOLUME, 'new', OPERATION, CREATE_RESULT)
            with self.assertRaisesRegex(storage.StorageError, 'BINDING_CONFLICT'):
                storage.prepare(FOREIGN, 'new', OPERATION, dict(CREATE_RESULT, volumeId=FOREIGN))
        self.assertEqual(1, len(self.format_calls()))

    def test_active_engine_prevents_attachment_preparation(self):
        self.command.return_value = 'active'
        with self.assertRaisesRegex(storage.StorageError, 'MUST_BE_INACTIVE'):
            storage.prepare(VOLUME, 'original')
        storage.mount_data.assert_not_called()
        self.assertEqual([], self.format_calls())
