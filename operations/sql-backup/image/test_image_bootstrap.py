import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

IMAGE = Path(__file__).resolve().parent
sys.path[:0] = [str(IMAGE), str(IMAGE.parent)]
import bootstrap
import lock_inputs

VOLUME = 'vol-' + 'a' * 17
IDENTITY = {'instanceId': 'i-' + 'b' * 17, 'imageId': 'ami-' + 'c' * 17, 'region': 'us-east-1',
            'accountId': '341936017254'}
OPERATION = 'attempt.prepare-storage'
CREATED = {'operationId': OPERATION, 'volumeId': VOLUME, 'snapshotId': '', 'volumeType': 'gp3',
           'encrypted': True}
S3 = {'manifestKey': 'sql/runs/' + 'a' * 32 + '/manifest.json', 'manifestVersion': 'v1/+=-'}
RECEIPT = {'packageSha256': 'd' * 64, 'packages': {'mssql-server': '16.0.4236.2-2'}}


def binding(kind):
    source = {'kind': kind}
    if kind in ('S3_BACKUP', 'EMPTY_DATABASE'):
        source.update(operationId=OPERATION, createResult=CREATED)
    if kind == 'S3_BACKUP':
        source.update(S3)
    return dict(IDENTITY, schemaVersion=1, attemptId='attempt', volumeId=VOLUME, source=source,
                packageSha256=RECEIPT['packageSha256'], configSha256='e'*64, caDerSha256='f'*64)


class BindingTests(unittest.TestCase):
    def test_admits_four_sources_and_denies_mutated_identity_and_exact_source(self):
        for kind in bootstrap.SOURCES:
            bootstrap.admit(binding(kind), IDENTITY, RECEIPT)
        with self.assertRaisesRegex(bootstrap.Blocked, 'INSTANCE_IDENTITY_MISMATCH'):
            bootstrap.admit(binding('ORIGINAL_VOLUME'), dict(IDENTITY, imageId='other'), RECEIPT)
        with self.assertRaisesRegex(bootstrap.Blocked, 'BAKED_PACKAGE_MISMATCH'):
            bootstrap.admit(binding('ORIGINAL_VOLUME'), IDENTITY, dict(RECEIPT, packageSha256='other'))
        bad = binding('S3_BACKUP')
        bad['source']['manifestVersion'] = 'null'
        with self.assertRaisesRegex(bootstrap.Blocked, 'EXACT_S3_SOURCE_REQUIRED'):
            bootstrap.admit(bad, IDENTITY, RECEIPT)
        bad = binding('EBS_SNAPSHOT')
        bad['source']['createResult'] = CREATED
        with self.assertRaisesRegex(bootstrap.Blocked, 'INVALID_BOOTSTRAP_SOURCE'):
            bootstrap.admit(bad, IDENTITY, RECEIPT)

    def test_polls_only_absent_device_and_reuses_storage_helper(self):
        host = object.__new__(bootstrap.Host)
        host.remaining = Mock(return_value=10)
        absent = bootstrap.storage.StorageError('EBS_DEVICE_NOT_VISIBLE')
        with patch.object(bootstrap.storage, 'block_device', side_effect=[absent, ('/dev/nvme1n1', '259:2')]), \
                patch.object(bootstrap.storage, 'prepare') as prepare, patch.object(bootstrap.time, 'sleep') as sleep:
            host.prepare_storage(binding('S3_BACKUP'))
        sleep.assert_called_once_with(2)
        prepare.assert_called_once_with(VOLUME, 'new', OPERATION, CREATED)
        with patch.object(bootstrap.storage, 'block_device', side_effect=bootstrap.storage.StorageError('EBS_DEVICE_NOT_UNIQUE')), \
                patch.object(bootstrap.storage, 'prepare') as prepare:
            with self.assertRaisesRegex(bootstrap.storage.StorageError, 'NOT_UNIQUE'):
                host.prepare_storage(binding('ORIGINAL_VOLUME'))
        prepare.assert_not_called()


    def test_prepare_storage_reports_new_completed_and_interrupted_mounts(self):
        host = object.__new__(bootstrap.Host)
        host.remaining = Mock(return_value=10)
        device = ('/dev/nvme1n1', '259:2')
        for present, ready, mode in ((False, None, 'EXECUTED'), (True, True, 'VERIFIED'), (True, False, 'RECONCILED')):
            host.steps = bootstrap.Steps()
            marker = Mock(**{'exists.return_value': present, 'is_symlink.return_value': False})
            with patch.object(bootstrap.storage, 'BINDING', marker),                     patch.object(bootstrap.storage, 'binding', return_value={'ready': ready}),                     patch.object(bootstrap.storage, 'block_device', return_value=device),                     patch.object(bootstrap.storage, 'prepare'):
                host.prepare_storage(binding('ORIGINAL_VOLUME'))
            self.assertEqual((mode, {'device', 'storage'}), (host.steps.mode, set(host.steps.milliseconds)))
        # The classification never reports an invalid binding first: storage.prepare keeps its own code.
        host.steps = bootstrap.Steps()
        invalid = bootstrap.storage.StorageError('STORAGE_BINDING_PERMISSIONS')
        with patch.object(bootstrap.storage, 'BINDING', Mock(**{'exists.return_value': True})),                 patch.object(bootstrap.storage, 'binding', side_effect=invalid),                 patch.object(bootstrap.storage, 'block_device', return_value=device),                 patch.object(bootstrap.storage, 'prepare', side_effect=invalid) as prepare:
            with self.assertRaisesRegex(bootstrap.storage.StorageError, 'STORAGE_BINDING_PERMISSIONS'):
                host.prepare_storage(binding('ORIGINAL_VOLUME'))
        prepare.assert_called_once()


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.state = Path(scratch)
        self.enterContext(patch.object(bootstrap, 'STATE', self.state))
        self.enterContext(patch.object(bootstrap, 'read_file', side_effect=lambda path, **_: path.read_bytes()))
        self.host = object.__new__(bootstrap.Host)
        self.host.remaining = Mock(return_value=10)
        self.host.verify_storage = Mock()
        self.restores = self.state / 'v2-restores'
        self.restores.mkdir()
        self.config = {'RestoreDirectory': str(self.restores)}
        self.host.configure_backup = Mock(return_value=self.config)
        self.host.sql_user = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        self.host.verify_tls = Mock()
        self.host.engine = Mock(return_value='fixture-password')
        self.host.native = Mock(return_value=True)
        self.host.sql = Mock(return_value=subprocess.CompletedProcess([], 0))
        self.path = self.state / 'public-config'

    def test_recovery_reports_executed_verified_and_reconciled_runs(self):
        self.host.steps = bootstrap.Steps()
        value = binding('ORIGINAL_VOLUME')
        self.host.recover(value, self.path, RECEIPT, None)
        self.assertEqual('EXECUTED', self.host.steps.mode)
        self.assertTrue({'config', 'tls', 'database'} <= set(self.host.steps.milliseconds))
        self.host.steps = bootstrap.Steps()
        self.host.recover(value, self.path, RECEIPT, None)
        self.assertEqual(('VERIFIED', {'config', 'tls', 'layout'}),
                         (self.host.steps.mode, set(self.host.steps.milliseconds)))
        bootstrap.journal('database.json', {'status': 'STARTED'})
        self.host.steps = bootstrap.Steps()
        self.host.recover(binding('EBS_SNAPSHOT'), self.path, RECEIPT, None)
        self.assertEqual(('RECONCILED', {'config', 'tls', 'layout', 'checkdb'}),
                         (self.host.steps.mode, set(self.host.steps.milliseconds)))

    def staged_copy(self):
        run = self.restores / ('a' * 32)
        run.mkdir()
        (run / 'download.bak').write_bytes(b'staged backup')
        (self.restores / 'operation.lock').touch()
        return run

    def test_all_four_sources_use_same_gates_and_resume_without_repeating_mutation(self):
        for kind, (_, action) in bootstrap.SOURCES.items():
            with self.subTest(kind=kind):
                (self.state / 'database.json').unlink(missing_ok=True)
                self.host.native.reset_mock()
                value = binding(kind)
                self.host.recover(value, self.path, RECEIPT)
                self.host.native.assert_called_once_with(action, 'fixture-password', self.config, value['source'])
                self.host.recover(value, self.path, RECEIPT)
                self.host.native.assert_called_with('verify-database-layout', 'fixture-password', self.config,
                                                    value['source'])
                self.assertEqual(2, self.host.native.call_count)
        self.host.engine.assert_called_with('16.0.4236.2')

    def test_missing_tls_never_starts_the_engine_or_databases(self):
        self.host.verify_tls.side_effect = bootstrap.Blocked('MISSING_TLS')
        with self.assertRaisesRegex(bootstrap.Blocked, 'MISSING_TLS'):
            self.host.recover(binding('EMPTY_DATABASE'), self.path, RECEIPT)
        self.host.engine.assert_not_called()
        self.host.native.assert_not_called()
        self.assertFalse((self.state / 'database.json').exists())

    def test_interrupted_restore_is_unknown_even_if_readback_could_find_a_database(self):
        self.host.native.side_effect = subprocess.TimeoutExpired('restore', 1)
        value = binding('S3_BACKUP')
        with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_RESTORE_RESULT_UNKNOWN'):
            self.host.recover(value, self.path, RECEIPT)
        self.host.native.reset_mock()
        self.host.engine.reset_mock()
        with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_RESTORE_RESULT_UNKNOWN'):
            self.host.recover(value, self.path, RECEIPT)
        self.host.native.assert_not_called()
        self.host.engine.assert_not_called()

    def test_interrupted_attach_uses_layout_and_integrity_evidence_without_reattaching(self):
        bootstrap.journal('database.json', {'status': 'STARTED'})
        self.host.sql.return_value = subprocess.CompletedProcess([], 1)
        value = binding('EBS_SNAPSHOT')
        with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_DATABASE_RESULT_UNKNOWN'):
            self.host.recover(value, self.path, RECEIPT)
        self.host.sql.return_value = subprocess.CompletedProcess([], 0)
        self.host.recover(value, self.path, RECEIPT)
        self.assertEqual(['verify-database-layout', 'verify-database-layout'],
                         [call.args[0] for call in self.host.native.call_args_list])
        self.assertEqual('VERIFIED', json.loads((self.state / 'database.json').read_bytes())['status'])

    def test_restore_command_uses_exact_versions_and_only_a_strict_local_connection(self):
        self.host.run = Mock(return_value=subprocess.CompletedProcess([], 0))
        self.assertTrue(bootstrap.Host.native(self.host, 'restore', 'fixture-password', {}, S3))
        call = self.host.run.call_args
        self.assertEqual(('--aws', '--ec2-role', '--manifest-key', S3['manifestKey'], '--manifest-version',
                          S3['manifestVersion']), call.args[-6:])
        self.assertTrue(call.kwargs['as_mssql'])
        self.assertNotIn('fixture-password', call.args)
        connection = call.kwargs['env']['SQL_RESTORE_CONNECTION_STRING']
        self.assertIn('TrustServerCertificate=False', connection)
        self.assertIn('HostNameInCertificate=sql.demo.internal', connection)


    def test_restore_rejected_before_sql_restore_is_a_settled_typed_failure(self):
        value = binding('S3_BACKUP')

        def rejected(*_):
            self.host.native_code = 'DOWNLOAD_HASH_MISMATCH'
            return False

        self.host.native.side_effect = rejected
        with self.assertRaisesRegex(bootstrap.Failed, 'BACKUP_CONTENT_REJECTED'):
            self.host.recover(value, self.path, RECEIPT)
        self.assertEqual({'status': 'FAILED', 'code': 'BACKUP_CONTENT_REJECTED'},
                         json.loads((self.state / 'database.json').read_bytes()))
        self.host.native.reset_mock()
        self.host.engine.reset_mock()
        with self.assertRaisesRegex(bootstrap.Failed, 'BACKUP_CONTENT_REJECTED'):
            self.host.recover(value, self.path, RECEIPT)
        self.host.native.assert_not_called()
        self.host.engine.assert_not_called()

    def test_verified_restore_discards_its_staged_copy_only_after_the_receipt(self):
        run = self.staged_copy()
        statuses = []
        discard = bootstrap.Host.discard_restore_download

        def recorded(config):
            statuses.append(json.loads((self.state / 'database.json').read_bytes())['status'])
            discard(self.host, config)

        self.host.discard_restore_download = recorded
        value = binding('S3_BACKUP')
        self.host.recover(value, self.path, RECEIPT)
        self.assertEqual(['VERIFIED'], statuses)
        self.assertFalse(run.exists())
        self.assertEqual(['operation.lock'], [item.name for item in self.restores.iterdir()])
        # A resumed verified receipt repeats the cleanup without needing the copy.
        self.host.recover(value, self.path, RECEIPT)
        self.assertEqual(['VERIFIED', 'VERIFIED'], statuses)

    def test_started_unknown_or_rejected_restore_keeps_its_staged_copy(self):
        run = self.staged_copy()
        value = binding('S3_BACKUP')
        self.host.native.side_effect = subprocess.TimeoutExpired('restore', 1)
        for _ in range(2):
            with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_RESTORE_RESULT_UNKNOWN'):
                self.host.recover(value, self.path, RECEIPT)
            self.assertTrue((run / 'download.bak').exists())
        for code, expected in (('NATIVE_VERIFY_ACCESS_FAILED', 'BACKUP_READ_FAILED'),
                               ('NATIVE_VERIFYONLY_FAILED', 'BACKUP_VERIFYONLY_FAILED')):
            with self.subTest(code=code):
                (self.state / 'database.json').unlink()

                def rejected(*_):
                    self.host.native_code = code
                    return False

                self.host.native.side_effect = rejected
                with self.assertRaisesRegex(bootstrap.Failed, expected):
                    self.host.recover(value, self.path, RECEIPT)
                self.assertTrue((run / 'download.bak').exists())

    def test_unexpected_restore_staging_blocks_cleanup_without_removing_it(self):
        outside = self.state / 'outside.bak'
        outside.write_bytes(b'not staged')
        for name, prepare in (('extra file', lambda run: (run / 'other').touch()),
                              ('second run', lambda run: (self.restores / ('b' * 32)).mkdir()),
                              ('linked copy', lambda run: ((run / 'download.bak').unlink(),
                                                           (run / 'download.bak').symlink_to(outside)))):
            with self.subTest(name):
                for item in self.restores.iterdir():
                    if item.is_dir() and not item.is_symlink():
                        for child in item.iterdir():
                            child.unlink()
                        item.rmdir()
                run = self.staged_copy()
                prepare(run)
                listing = lambda: sorted(str(path.relative_to(self.restores)) for path in self.restores.rglob('*'))
                before = listing()
                with self.assertRaisesRegex(bootstrap.Blocked, 'RESTORE_STAGING_UNEXPECTED'):
                    self.host.discard_restore_download(self.config)
                self.assertEqual(before, listing())
                self.assertTrue(outside.exists())

    def test_unclassified_restore_or_attach_failures_stay_unknown(self):
        for kind, code, expected in (('S3_BACKUP', 'OPERATION_FAILED', 'SQL_RESTORE_RESULT_UNKNOWN'),
                                     ('S3_BACKUP', 'SQL_FILES_OUTSIDE_DATA_LAYOUT', 'SQL_RESTORE_RESULT_UNKNOWN'),
                                     ('EBS_SNAPSHOT', 'INSUFFICIENT_SPACE', 'SQL_DATABASE_RESULT_UNKNOWN')):
            with self.subTest(kind=kind, code=code):
                (self.state / 'database.json').unlink(missing_ok=True)

                def failed(*_):
                    self.host.native_code = code
                    return False

                self.host.native.side_effect = failed
                with self.assertRaisesRegex(bootstrap.Unknown, expected):
                    self.host.recover(binding(kind), self.path, RECEIPT)
                self.assertEqual('STARTED', json.loads((self.state / 'database.json').read_bytes())['status'])

    def test_native_failure_code_comes_only_from_the_sanitized_stderr_record(self):
        result = lambda stderr: subprocess.CompletedProcess([], 1, b'', stderr)
        self.assertEqual('DOWNLOAD_HASH_MISMATCH', bootstrap.native_code(
            result(b'noise\n{"Status":"FAILED","Code":"DOWNLOAD_HASH_MISMATCH"}\n')))
        for stderr in (b'', b'not json', b'{"Status":"OK","Code":"X"}', b'{"Status":"FAILED","Code":"lower case"}'):
            self.assertIsNone(bootstrap.native_code(result(stderr)))
        self.host.run = Mock(return_value=result(b'{"Status":"FAILED","Code":"INSUFFICIENT_SPACE"}'))
        self.assertFalse(bootstrap.Host.native(self.host, 'restore', 'fixture-password', {}, S3))
        self.assertEqual('INSUFFICIENT_SPACE', self.host.native_code)


WRITER = {'Generation': 5, 'InstanceId': IDENTITY['instanceId'], 'ProvisioningId': 'attempt',
          'DataVolumeId': VOLUME, 'ActivatedUtc': '2026-11-27T15:00:00Z'}
START = dict(IDENTITY, schemaVersion=1, operation='start-backups', volumeId=VOLUME, writer=WRITER,
             packageSha256=RECEIPT['packageSha256'], configSha256='e' * 64)


class StartBackupTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = scratch
        self.state = scratch / 'state'
        self.state.mkdir()
        self.staging = scratch / 'staging'
        self.staging.mkdir()
        config = json.dumps({'Database': 'demodb', 'Prefix': 'lab/sql', 'StagingDirectory': str(self.staging)}).encode()
        (scratch / 'config.json').write_bytes(config)
        start = dict(START, configSha256=hashlib.sha256(config).hexdigest())
        self.start = start
        paths = {'STATE': self.state, 'BACKUP_CONFIG': scratch / 'config.json', 'BACKUP_WRITER': scratch / 'writer.json',
                 'BACKUP_CREDENTIALS': scratch / 'credentials', 'BACKUP_DROP_IN': scratch / 'dropin/credentials.conf'}
        self.enterContext(patch.multiple(bootstrap, **paths))
        self.enterContext(patch.object(bootstrap, 'read_file', side_effect=lambda path, **_: path.read_bytes()))
        self.enterContext(patch.object(bootstrap.storage, 'owned_directory'))
        bootstrap.journal('binding.json', dict(binding('S3_BACKUP'), configSha256=start['configSha256']))
        bootstrap.journal('database.json', {'status': 'VERIFIED'})
        (self.state / 'sa.secret').write_text('Host9!' + 'a' * 64)
        self.host = object.__new__(bootstrap.Host)
        self.host.sql_user = SimpleNamespace(pw_uid=os.getuid())
        self.host.remaining = Mock(return_value=600)
        self.host.verify_storage = Mock()
        self.host.checked = Mock(return_value=b'')
        self.host.run = Mock(side_effect=self.first_run)
        self.outcome = 'REMOTE_VERIFIED'

    def first_run(self, *args, **_):
        run_id = 'b' * 32
        attempt = {'Id': run_id, 'Stage': self.outcome, 'Utc': '2099-01-01T00:00:00.1234567+00:00'}
        if self.outcome == 'FAILED':
            attempt['Code'] = 'DATABASE_OUTSIDE_LAB_BOUND'
        (self.staging / 'last-attempt.json').write_text(json.dumps(attempt))
        manifest = {'Id': run_id, 'Writer': WRITER}
        (self.staging / 'last-success.json').write_text(json.dumps({
            'ManifestKey': f'lab/sql/runs/{run_id}/manifest.json', 'ManifestVersion': 'manifest-v1', 'Manifest': manifest}))
        return subprocess.CompletedProcess(args, 0 if self.outcome == 'REMOTE_VERIFIED' else 1)

    def test_admission_binds_the_confirmed_writer_to_this_host(self):
        bootstrap.admit_backups(START, IDENTITY, RECEIPT)
        for changes, code in (({'writer': dict(WRITER, InstanceId='i-' + 'f' * 17)}, 'INVALID_BACKUP_WRITER_LINEAGE'),
                              ({'writer': dict(WRITER, ActivatedUtc='yesterday')}, 'INVALID_BACKUP_WRITER_LINEAGE'),
                              ({'writer': dict(WRITER, Generation=0)}, 'INVALID_BACKUP_WRITER_LINEAGE'),
                              ({'instanceId': 'i-' + 'f' * 17}, 'INSTANCE_IDENTITY_MISMATCH'),
                              ({'source': {}}, 'INVALID_BACKUP_START_BINDING')):
            with self.subTest(code=code):
                with self.assertRaisesRegex(bootstrap.Blocked, code):
                    bootstrap.admit_backups(dict(START, **changes), IDENTITY, RECEIPT)

    def test_provisions_credentials_lineage_and_timer_then_reports_the_first_backup(self):
        result = self.host.start_backups(self.start)
        self.assertEqual({'status': 'BACKUPS_STARTED', 'instanceId': IDENTITY['instanceId'], 'volumeId': VOLUME,
                          'generation': 5, 'producer': 'ENABLED', 'firstRun': 'REMOTE_VERIFIED',
                          'manifestKey': 'lab/sql/runs/' + 'b' * 32 + '/manifest.json',
                          'manifestVersion': 'manifest-v1'}, result)
        self.assertEqual(WRITER, json.loads((self.root / 'writer.json').read_text()))
        sql = self.host.checked.call_args_list[0]
        self.assertNotIn(b'Host9!', b' '.join(arg.encode() for arg in sql.args))
        self.assertIn(b'ALTER USER [td_backup_dev] WITH LOGIN = [td_backup_dev]', sql.kwargs['input'])
        backup = (self.root / 'credentials/backup-connection').read_text()
        self.assertIn('TrustServerCertificate=False;HostNameInCertificate=sql.demo.internal', backup)
        self.assertEqual(0o600, (self.root / 'credentials/backup-connection').stat().st_mode & 0o777)
        self.assertIn('LoadCredential=\n', (self.root / 'dropin/credentials.conf').read_text())
        commands = [call.args[:3] for call in self.host.checked.call_args_list[1:]]
        self.assertEqual([('systemctl', 'daemon-reload'), ('systemctl', 'enable', '--now')], commands)
        self.assertEqual(('systemctl', 'start', 'sql-backup.service'), self.host.run.call_args.args)
        self.assertEqual('ENABLED', json.loads((self.state / 'backups.json').read_text())['status'])
        # A repeat reuses the provisioned credentials and runs another backup.
        self.host.start_backups(self.start)
        self.assertEqual(1, sum(call.kwargs.get('input') is not None for call in self.host.checked.call_args_list))

    def test_failed_first_run_keeps_the_producer_enabled_and_reports_the_code(self):
        self.outcome = 'FAILED'
        result = self.host.start_backups(self.start)
        self.assertEqual(('ENABLED', 'FAILED', 'DATABASE_OUTSIDE_LAB_BOUND'),
                         (result['producer'], result['firstRun'], result['firstRunCode']))
        self.assertNotIn('manifestKey', result)

    def test_unproven_first_run_conflicting_writer_or_interrupted_setup_are_not_success(self):
        self.outcome = 'STARTED'
        with self.assertRaisesRegex(bootstrap.Unknown, 'FIRST_BACKUP_RESULT_UNKNOWN'):
            self.host.start_backups(self.start)
        self.outcome = 'REMOTE_VERIFIED'
        self.host.run.side_effect = subprocess.TimeoutExpired('systemctl', 1)
        with self.assertRaisesRegex(bootstrap.Unknown, 'FIRST_BACKUP_RESULT_UNKNOWN'):
            self.host.start_backups(self.start)
        with self.assertRaisesRegex(bootstrap.Blocked, 'BACKUP_WRITER_CONFLICT'):
            self.host.start_backups(dict(self.start, writer=dict(WRITER, Generation=6)))
        bootstrap.journal('backups.json', {'status': 'STARTED', 'writer': WRITER})
        with self.assertRaisesRegex(bootstrap.Unknown, 'BACKUP_PRODUCER_SETUP_UNKNOWN'):
            self.host.start_backups(self.start)

    def test_requires_a_verified_database_and_no_unmanaged_producer(self):
        bootstrap.journal('database.json', {'status': 'STARTED'})
        with self.assertRaisesRegex(bootstrap.Blocked, 'VERIFIED_SQL_WRITER_REQUIRED'):
            self.host.start_backups(self.start)
        bootstrap.journal('database.json', {'status': 'VERIFIED'})
        (self.root / 'writer.json').write_text('{}')
        with self.assertRaisesRegex(bootstrap.Blocked, 'UNMANAGED_BACKUP_PRODUCER'):
            self.host.start_backups(self.start)
        self.host.checked.assert_not_called()

    def test_setup_mode_distinguishes_new_interrupted_and_enabled_producers(self):
        runs = []
        for journal in (None, None, {'status': 'PROVISIONED', 'writer': WRITER}):
            if journal:
                bootstrap.journal('backups.json', journal)
            self.host.steps = bootstrap.Steps()
            self.host.start_backups(self.start)
            runs.append((self.host.steps.mode, set(self.host.steps.milliseconds)))
        # Every run executes its own backup; only a new setup provisions credentials.
        self.assertEqual([('EXECUTED', {'credentials', 'timer', 'firstRun'}), ('VERIFIED', {'timer', 'firstRun'}),
                          ('RECONCILED', {'timer', 'firstRun'})], runs)

    def test_dotnet_attempt_time_parses_on_the_image_python(self):
        self.assertEqual(4102444800.123456, bootstrap.utc_seconds('2100-01-01T00:00:00.1234567+00:00'))
        self.assertEqual(4102444800.0, bootstrap.utc_seconds('2100-01-01T00:00:00Z'))


class ProducerControlTests(unittest.TestCase):
    """Pause and resume act only on the producer that start-backups enabled for this lineage."""

    first_run = StartBackupTests.first_run

    def setUp(self):
        StartBackupTests.setUp(self)
        self.host.start_backups(self.start)
        self.host.checked.reset_mock()
        self.control = []
        self.reply = (0, {'Status': 'INHIBITED_LOCAL_IDLE', 'RemoteOutcome': 'REMOTE_VERIFIED_CLEANUP_VERIFIED'})

        def run(*args, **kwargs):
            self.control.append((args, kwargs))
            code, body = self.reply
            text = json.dumps(body)
            return subprocess.CompletedProcess(args, code, text if code == 0 else '', '' if code == 0 else text)

        self.host.run = Mock(side_effect=run)
        self.host.steps = bootstrap.Steps()

    def binding(self, action):
        return dict(self.start, operation=action)

    def test_pause_stops_scheduling_then_inhibits_as_the_service_user(self):
        bootstrap.admit_backups(self.binding('pause-backups'), IDENTITY, RECEIPT, 'pause-backups')
        result = self.host.pause_backups(self.binding('pause-backups'))
        self.assertEqual({'status': 'BACKUPS_PAUSED', 'instanceId': IDENTITY['instanceId'], 'volumeId': VOLUME,
                          'generation': 5, 'producer': 'INHIBITED', 'lastJob': 'REMOTE_VERIFIED_CLEANUP_VERIFIED'},
                         result)
        self.assertEqual(('systemctl', 'stop', 'sql-backup.timer'), self.host.checked.call_args.args)
        args, kwargs = self.control[0]
        self.assertEqual(('inhibit', '--config'), args[4:6])
        self.assertTrue(kwargs['as_mssql'])
        self.assertEqual('PAUSED', json.loads((self.state / 'producer.json').read_text())['status'])

    def test_an_active_job_is_never_killed_and_an_unreadable_result_stays_unknown(self):
        self.reply = (1, {'Status': 'FAILED', 'Code': 'JOB_ACTIVE'})
        with self.assertRaises(bootstrap.ProducerRefused) as refused:
            self.host.pause_backups(self.binding('pause-backups'))
        self.assertEqual(('FAILED', 'BACKUP_JOB_ACTIVE', 'INHIBITED'),
                         tuple(refused.exception.receipt[k] for k in ('status', 'code', 'producer')))
        self.assertFalse(any('kill' in ' '.join(map(str, args)) for args, _ in self.control))
        self.reply = (1, {'Status': 'FAILED', 'Code': 'HOST_OPERATION_FAILED'})
        with self.assertRaisesRegex(bootstrap.Unknown, 'BACKUP_PAUSE_RESULT_UNKNOWN'):
            self.host.pause_backups(self.binding('pause-backups'))

    def test_resume_lifts_the_inhibition_before_restarting_the_schedule(self):
        self.reply = (0, {'Status': 'RESUMED', 'RemoteEffects': 'NOT_REPLAYED'})
        result = self.host.resume_backups(self.binding('resume-backups'))
        self.assertEqual(('BACKUPS_RESUMED', 'ENABLED', 'OPERATOR_RESUMED'),
                         (result['status'], result['producer'], result['lastJob']))
        self.assertEqual('resume', self.control[0][0][4])
        self.assertEqual(('systemctl', 'start', 'sql-backup.timer'), self.host.checked.call_args.args)
        self.reply = (1, {'Status': 'FAILED', 'Code': 'SYMLINK_DENIED'})
        with self.assertRaisesRegex(bootstrap.Unknown, 'BACKUP_RESUME_RESULT_UNKNOWN'):
            self.host.resume_backups(self.binding('resume-backups'))

    def test_control_requires_the_enabled_producer_of_this_exact_writer(self):
        with self.assertRaisesRegex(bootstrap.Blocked, 'ENABLED_BACKUP_PRODUCER_REQUIRED'):
            self.host.pause_backups(dict(self.binding('pause-backups'), writer=dict(WRITER, Generation=6)))
        bootstrap.journal('backups.json', {'status': 'PROVISIONED', 'writer': WRITER})
        with self.assertRaisesRegex(bootstrap.Blocked, 'ENABLED_BACKUP_PRODUCER_REQUIRED'):
            self.host.resume_backups(self.binding('resume-backups'))
        with self.assertRaisesRegex(bootstrap.Blocked, 'INVALID_BACKUP_START_BINDING'):
            bootstrap.admit_backups(self.binding('pause-backups'), IDENTITY, RECEIPT, 'resume-backups')
        self.assertEqual([], self.control)


class EngineTests(unittest.TestCase):
    def test_first_setup_and_interruption_reuse_the_same_private_password(self):
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        paths = {'STATE': scratch, 'SQL_HOME': scratch}
        with patch.multiple(bootstrap, **paths), \
                patch.object(bootstrap, 'read_file', side_effect=lambda path, **_: path.read_bytes()), \
                patch.object(bootstrap.time, 'sleep'):
            host = object.__new__(bootstrap.Host)
            calls = []

            def window():
                # The command window closes while SQL still has no system databases.
                calls.append(1)
                if len(calls) > 4:
                    raise bootstrap.Retryable('BOOTSTRAP_DEADLINE_EXCEEDED')
                return 10
            host.remaining = window
            host.checked = Mock()
            host.run = Mock(return_value=subprocess.CompletedProcess([], 0))
            master = scratch / 'data/master.mdf'
            master.parent.mkdir()
            host.sql = Mock(side_effect=[subprocess.CompletedProcess([], 1),
                                         subprocess.CompletedProcess([], 0, b'4|16.0.4236.2\n')])
            with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_ENGINE_SETUP_UNKNOWN'):
                host.engine('16.0.4236.2')
            host.remaining = Mock(return_value=10)
            password = (scratch / 'sa.secret').read_text()
            start = host.run.call_args
            self.assertEqual(password, start.kwargs['env']['MSSQL_SA_PASSWORD'])
            self.assertNotIn(password, start.args)
            self.assertEqual(0o600, (scratch / 'sa.secret').stat().st_mode & 0o777)
            self.assertTrue((scratch / 'engine-started.json').is_file())

            master.touch()
            self.assertEqual(password, host.engine('16.0.4236.2'))
            self.assertEqual(1, sum(call.args[0] == '/opt/mssql/bin/mssql-conf'
                                    for call in host.run.call_args_list))
            self.assertEqual(2, host.sql.call_count)

    def test_slow_setup_on_a_cold_root_volume_is_awaited_within_the_window(self):
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        master = scratch / 'data/master.mdf'
        master.parent.mkdir()
        sleeps = []

        def sleep(seconds):
            # SQL finishes creating its system databases after setup has timed out.
            sleeps.append(seconds)
            if len(sleeps) == 3:
                master.touch()

        def run(*args, **kwargs):
            if args[0] == '/opt/mssql/bin/mssql-conf':
                self.assertEqual(900, kwargs['timeout'])
                raise subprocess.TimeoutExpired(args, kwargs['timeout'])
            return subprocess.CompletedProcess([], 0)
        with patch.multiple(bootstrap, STATE=scratch, SQL_HOME=scratch), \
                patch.object(bootstrap, 'read_file', side_effect=lambda path, **_: path.read_bytes()), \
                patch.object(bootstrap.time, 'sleep', side_effect=sleep):
            host = object.__new__(bootstrap.Host)
            host.remaining = Mock(return_value=10)
            host.checked = Mock()
            host.run = Mock(side_effect=run)
            host.sql = Mock(return_value=subprocess.CompletedProcess([], 0, b'4|16.0.4236.2\n'))
            password = host.engine('16.0.4236.2')
            self.assertEqual((scratch / 'sa.secret').read_text(), password)
            self.assertEqual(1, sum(call.args[0] == '/opt/mssql/bin/mssql-conf' for call in host.run.call_args_list))
            self.assertGreaterEqual(len(sleeps), 3)


class TlsHandoffTests(unittest.TestCase):
    def test_pinned_ca_dns_and_instance_key_are_checked_with_openssl(self):
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (scratch / 'private').mkdir()
        ca, leaf, key = (scratch / name for name in ('ca.crt', 'server.crt', 'private/server.key'))
        issuer, csr, extensions = (scratch / name for name in ('fixture-ca.key', 'leaf.csr', 'ext.conf'))
        trust = scratch / 'trusted.crt'

        def openssl(*args):
            return subprocess.run(['openssl', *map(str, args)], capture_output=True, check=True).stdout

        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', issuer, '-out', ca,
                '-subj', '/CN=fixture CA', '-days', '1', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                '-addext', 'keyUsage=critical,keyCertSign', '-addext', 'subjectKeyIdentifier=hash')
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', csr,
                '-subj', '/CN=sql.demo.internal')
        extensions.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                              'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
                              'subjectAltName=DNS:sql.demo.internal\nextendedKeyUsage=serverAuth\n')
        openssl('x509', '-req', '-in', csr, '-CA', ca, '-CAkey', issuer, '-out', leaf, '-set_serial', '1',
                '-days', '1', '-extfile', extensions)
        ca.chmod(0o644)
        leaf.chmod(0o644)
        key.chmod(0o600)
        expected = hashlib.sha256(openssl('x509', '-in', ca, '-outform', 'DER')).hexdigest()
        host = object.__new__(bootstrap.Host)
        host.sql_user = SimpleNamespace(pw_uid=os.getuid())

        def run(*args, **_):
            if args[0] == 'update-ca-certificates':
                self.fail('The fixture uses its own trust file')
            args = [str(trust) if arg == '/etc/ssl/certs/ca-certificates.crt' else arg for arg in args]
            return subprocess.run(args, capture_output=True, check=False)

        host.run = run
        with patch.multiple(bootstrap, TLS=scratch, TRUST=trust), \
                patch.object(bootstrap, 'read_file', side_effect=lambda path, **_: path.read_bytes()):
            host.verify_tls(expected, pair=scratch)
            self.assertEqual(ca.read_bytes(), trust.read_bytes())
            with self.assertRaisesRegex(bootstrap.Blocked, 'SQL_TLS_CA_MISMATCH'):
                host.verify_tls('a'*64, pair=scratch)
            key.write_bytes(issuer.read_bytes())
            with self.assertRaisesRegex(bootstrap.Blocked, 'SQL_TLS_KEY_MISMATCH'):
                host.verify_tls(expected, pair=scratch)
            ca.write_bytes(ca.read_bytes() * 2)
            with self.assertRaisesRegex(bootstrap.Blocked, 'SQL_TLS_ONE_CERTIFICATE_PER_FILE_REQUIRED'):
                host.verify_tls(expected, pair=scratch)


class InputTests(unittest.TestCase):
    def test_lock_admits_only_reviewed_bytes_base_and_exact_packages(self):
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch)
            for name in ('sql-backup.tar', 'fixture.deb'):
                (folder / name).write_bytes(name.encode())
            versions = {name: '1.0' for name in lock_inputs.REQUIRED}
            versions.update({'mssql-server': '16.0.4236.2-2', 'msodbcsql18': '18.5.1.1-1',
                             'mssql-tools18': '18.5.1.1-1'})
            with patch.object(lock_inputs, 'package_versions', return_value=versions):
                with self.assertRaisesRegex(ValueError, 'ENV_VAR'):
                    lock_inputs.seal(folder, IDENTITY['imageId'], 'a'*40, '3.3.2745.0')
                expected = lock_inputs.seal(folder, IDENTITY['imageId'], 'a'*40, '3.3.2746.0')
                lock_inputs.verify(folder, IDENTITY['imageId'], expected)
                with self.assertRaisesRegex(ValueError, 'version lock'):
                    lock_inputs.verify(folder, 'ami-' + 'b'*17, expected)
                (folder / 'fixture.deb').write_bytes(b'drift')
                with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                    lock_inputs.verify(folder, IDENTITY['imageId'], expected)
                (folder / 'secret.env').write_bytes(b'fixture')
                with self.assertRaisesRegex(ValueError, 'Unexpected or missing'):
                    lock_inputs.verify(folder, IDENTITY['imageId'], expected)

    def test_bake_entry_is_parseable_and_has_an_encrypted_temporary_root(self):
        subprocess.run(['bash', '-n', str(IMAGE / 'bake.sh')], check=True)
        bake = (IMAGE / 'bake.sh').read_text()
        install, = [line for line in bake.splitlines() if line.startswith('apt-get ') and ' install ' in line]
        # Offline: no repository sources or lists, so base-image lists cannot replace the sealed files.
        for option in ('"Dir::Etc::SourceList=$offline/sources.list"', '"Dir::Etc::SourceParts=$offline/sources.list.d"',
                       '"Dir::State::Lists=$offline/lists"', 'install -y "$PWD"/*.deb'):
            self.assertIn(option, install)
        self.assertIn(': > "$offline/sources.list"', bake)
        self.assertNotIn('--no-download', install)
        # Only the package's SQL Agent default may be removed; the host rejects any other mssql.conf.
        self.assertIn("== '[sqlagent]enabled=false' ]]", bake)
        recipe = json.loads((IMAGE / 'sql-ubuntu.pkr.json').read_text())
        builder = recipe['source']['amazon-ebs']['sql']
        root, = builder['launch_block_device_mappings']
        self.assertTrue(root['encrypted'] and root['delete_on_termination'])
        self.assertEqual('required', builder['metadata_options']['http_tokens'])
        self.assertNotIn('iam_instance_profile', builder)


REPOSITORY = IMAGE.parents[2]
SECRET = {'secretArn': f"arn:aws:secretsmanager:us-east-1:{IDENTITY['accountId']}:secret:demo/dev/db/sql-app-password-Ab12Cd",
          'versionId': 'b' * 32}


def runtime_binding(action, **changes):
    value = dict(IDENTITY, schemaVersion=1, operation=action, attemptId='attempt', volumeId=VOLUME, generation=1,
                 packageSha256=RECEIPT['packageSha256'], configSha256='e' * 64, caDerSha256='f' * 64)
    value.update({'apply-schema': {'schemaSha256': bootstrap.SCHEMA_SHA256}, 'activate-runtime': {'runtimeSecret': SECRET}}[action])
    return dict(value, **changes)


def facts(**changes):
    """A database with the approved schema and a minimal, mapped and disabled runtime principal."""
    return dict({'objects': 5, 'runtimeLogin': 'DISABLED', 'migratorLogin': 'ABSENT', 'runtimeUser': 'MAPPED',
                 'serverExtras': 0, 'databaseExtras': 0, 'grants': 4, 'unexpectedGrants': 0, 'sessions': 0,
                 'migrations': bootstrap.MIGRATIONS, 'columns': bootstrap.SCHEMA_COLUMNS, 'primaryKey': 'PK_DemoTexts',
                 'updateability': 'READ_WRITE'}, **changes)


EMPTY = facts(objects=0, runtimeLogin='ABSENT', runtimeUser='ABSENT', grants=0, migrations=[], columns='', primaryKey='')
ACTIVE = facts(runtimeLogin='ENABLED')


class RuntimeBindingTests(unittest.TestCase):
    def test_runtime_bindings_name_the_recovered_host_and_only_the_runtime_secret(self):
        for action in ('apply-schema', 'activate-runtime'):
            bootstrap.admit_runtime(runtime_binding(action), IDENTITY, RECEIPT, action)
        cases = {'INVALID_RUNTIME_BINDING': [(runtime_binding('apply-schema'), 'activate-runtime'),
                                             (runtime_binding('apply-schema', generation=0), 'apply-schema'),
                                             (runtime_binding('apply-schema', source={'kind': 'EMPTY_DATABASE'}), 'apply-schema'),
                                             (runtime_binding('activate-runtime', volumeId='vol-x'), 'activate-runtime')],
                 'INSTANCE_IDENTITY_MISMATCH': [(runtime_binding('apply-schema', imageId='ami-' + 'd' * 17), 'apply-schema')],
                 'BAKED_PACKAGE_MISMATCH': [(runtime_binding('apply-schema', packageSha256='0' * 64), 'apply-schema')],
                 'APPROVED_SCHEMA_MISMATCH': [(runtime_binding('apply-schema', schemaSha256='0' * 64), 'apply-schema')],
                 'RUNTIME_SECRET_REFERENCE_INVALID': [
                     (runtime_binding('activate-runtime', runtimeSecret=dict(SECRET, secretArn=SECRET['secretArn'].replace(
                         'sql-app-password', 'sql-sa-password'))), 'activate-runtime'),
                     (runtime_binding('activate-runtime', runtimeSecret=dict(SECRET, value='x')), 'activate-runtime')]}
        for code, values in cases.items():
            for value, action in values:
                with self.subTest(code=code), self.assertRaisesRegex(bootstrap.Blocked, code):
                    bootstrap.admit_runtime(value, IDENTITY, RECEIPT, action)

    def test_adapter_bindings_are_admitted_by_the_host(self):
        paths = [str(IMAGE.parent / 'recovery'), str(IMAGE.parent / 'storage')]
        sys.path[:0] = paths
        try:
            import runtime_steps
        finally:
            for path in paths:
                sys.path.remove(path)
        deployment = SimpleNamespace(account_id=IDENTITY['accountId'], region='us-east-1', image_id=IDENTITY['imageId'],
                                     package_sha256=RECEIPT['packageSha256'], config_sha256='e' * 64,
                                     ca_der_sha256='f' * 64, document_name='demo-dev-sql-recovery-volume',
                                     document_version='4', document_sha256='a' * 64)
        admission = SimpleNamespace(deployment=deployment, activation=SimpleNamespace(runtime_secret=SECRET))
        target = {'instanceId': IDENTITY['instanceId'], 'provisioningId': 'attempt', 'dataVolumeId': VOLUME}
        request = {'deadlineAt': '2026-11-27T15:13:00Z', 'candidateGeneration': 1}
        now = bootstrap.utc_seconds('2026-11-27T15:00:00Z')
        for operation, action in (('apply_sql_schema', 'apply-schema'), ('activate_sql_runtime', 'activate-runtime')):
            params = runtime_steps.command_input(admission, request, target, operation, now, 'c' * 64)
            self.assertEqual([action], params['Parameters']['Action'])
            sent = json.loads(base64.b64decode(params['Parameters']['BindingBase64'][0]))
            bootstrap.admit_runtime(sent, IDENTITY, RECEIPT, action)
        self.assertEqual(runtime_steps.APPROVED_SCHEMA_SHA256, bootstrap.SCHEMA_SHA256)
        self.assertEqual(runtime_steps.MIGRATIONS, bootstrap.MIGRATIONS)
        self.assertEqual(set(runtime_steps.ACTIVATION_FAILURES), set(bootstrap.ACTIVATION_REJECTIONS))


class ApprovedContractTests(unittest.TestCase):
    def test_schema_file_migrations_and_admission_query_match_the_api(self):
        schema = (REPOSITORY / 'operations/sql-backup/demodb-schema.sql').read_bytes().replace(b'\r\n', b'\n')
        self.assertEqual(bootstrap.SCHEMA_SHA256, hashlib.sha256(schema).hexdigest())
        migrations = sorted(path.stem for path in (REPOSITORY / 'demo-api/terragrunt-demo/Migrations').glob('2*.cs')
                            if not path.stem.endswith('.Designer'))
        self.assertEqual(migrations, bootstrap.MIGRATIONS)
        self.assertTrue(all(f"N'{name}'" in schema.decode() for name in migrations))
        source = (REPOSITORY / 'demo-api/terragrunt-demo/Data/RuntimeDatabasePermissions.cs').read_text()
        api = source.split('InspectionSql = """', 1)[1].split('""";', 1)[0]
        self.assertEqual(' '.join(api.split()), ' '.join(bootstrap.RUNTIME_INSPECTION.split()))
        self.assertIn("'demodb-schema.sql'", (IMAGE.parent / 'package.py').read_text())

    def test_activation_batch_escapes_the_password_and_enables_only_the_runtime_login(self):
        batch = bootstrap.Host.activation_batch("Fixture'Value9!x")
        self.assertIn("N'Fixture''Value9!x'", batch)
        self.assertEqual(1, batch.count('ENABLE;'))
        self.assertIn('ALTER LOGIN [recovery_app] ENABLE;', batch)
        self.assertNotIn('ALTER LOGIN [recovery_migrator] ENABLE', batch)
        self.assertLess(batch.index('THROW 51000, \'RUNTIME_PRINCIPAL_NOT_MINIMAL\''), batch.index('ENABLE;'))
        for statement in ('GRANT', 'DROP', 'sp_addrolemember', 'ALTER ROLE', 'READ_WRITE'):
            self.assertNotIn(statement, batch)


class RuntimeHostTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.state = Path(scratch)
        self.enterContext(patch.object(bootstrap, 'STATE', self.state))
        self.enterContext(patch.object(bootstrap, 'SCHEMA', REPOSITORY / 'operations/sql-backup/demodb-schema.sql'))
        self.enterContext(patch.object(bootstrap, 'read_file',
                                       side_effect=lambda path, **_: path.read_bytes().replace(b'\r\n', b'\n')))
        self.host = object.__new__(bootstrap.Host)
        self.host.remaining = Mock(return_value=10)
        self.recovered = binding('EMPTY_DATABASE')
        self.host.recovered = Mock(side_effect=lambda *_: (self.recovered, 'sa-fixture'))
        self.host.runtime_facts = Mock()
        self.host.sql_script = Mock(return_value=True)
        self.host.runtime_admitted = Mock(return_value=True)
        self.host.secret_value = Mock(return_value='Runtime9!' + 'a' * 20)

    def journal(self, name):
        path = self.state / name
        return json.loads(path.read_text()) if path.exists() else None

    def test_schema_runs_once_on_an_empty_database_and_a_repeat_only_verifies(self):
        self.host.runtime_facts.side_effect = [EMPTY, facts()]
        value = runtime_binding('apply-schema')
        result = self.host.apply_schema(value, RECEIPT)
        self.assertEqual({'status': 'SQL_SCHEMA_APPLIED', 'instanceId': IDENTITY['instanceId'], 'volumeId': VOLUME,
                          'attemptId': 'attempt', 'schemaSha256': bootstrap.SCHEMA_SHA256,
                          'migrations': bootstrap.MIGRATIONS}, result)
        (script, script_database), (principal, principal_database) = [call.args[1:] for call in self.host.sql_script.call_args_list]
        self.assertEqual((bootstrap.DATABASE, 'master'), (script_database, principal_database))
        self.assertEqual(bootstrap.SCHEMA_SHA256, hashlib.sha256(script).hexdigest())
        self.assertIn(b'ALTER LOGIN [recovery_app] DISABLE;', principal)
        self.assertNotIn(b'ENABLE', principal)
        self.assertEqual('APPLIED', self.journal('schema.json')['status'])
        self.host.sql_script.reset_mock()
        self.host.runtime_facts.side_effect = [ACTIVE]
        self.assertEqual(result, self.host.apply_schema(value, RECEIPT))
        self.host.sql_script.assert_not_called()

    def test_schema_never_touches_an_existing_or_uncertain_database(self):
        value = runtime_binding('apply-schema')
        for existing in (facts(), dict(EMPTY, objects=1), dict(EMPTY, runtimeLogin='DISABLED'),
                         dict(EMPTY, migratorLogin='DISABLED')):
            self.host.runtime_facts.side_effect = [existing]
            with self.subTest(existing=existing), self.assertRaisesRegex(bootstrap.Failed, 'SCHEMA_TARGET_NOT_EMPTY'):
                self.host.apply_schema(value, RECEIPT)
        self.assertIsNone(self.journal('schema.json'))
        self.host.sql_script.side_effect = [True, False]
        self.host.runtime_facts.side_effect = [EMPTY]
        with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_SCHEMA_RESULT_UNKNOWN'):
            self.host.apply_schema(value, RECEIPT)
        self.assertEqual('STARTED', self.journal('schema.json')['status'])
        self.host.sql_script.reset_mock()
        self.host.runtime_facts.side_effect = [dict(facts(), runtimeUser='ABSENT', grants=0)]
        with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_SCHEMA_RESULT_UNKNOWN'):
            self.host.apply_schema(value, RECEIPT)
        self.host.runtime_facts.side_effect = [facts()]
        self.assertEqual('SQL_SCHEMA_APPLIED', self.host.apply_schema(value, RECEIPT)['status'])
        self.host.sql_script.assert_not_called()
        self.recovered = binding('S3_BACKUP')
        with self.assertRaisesRegex(bootstrap.Blocked, 'SCHEMA_REQUIRES_NEW_DATABASE'):
            self.host.apply_schema(value, RECEIPT)

    def test_activation_enables_once_and_a_repeat_only_verifies(self):
        for before in (facts(), facts(runtimeLogin='ABSENT', runtimeUser='ORPHANED')):
            with self.subTest(before=before['runtimeLogin']):
                (self.state / 'runtime.json').unlink(missing_ok=True)
                self.host.sql_script.reset_mock()
                self.host.runtime_facts.side_effect = [before, ACTIVE]
                value = runtime_binding('activate-runtime')
                result = self.host.activate_runtime(value, RECEIPT)
                self.assertEqual({'status': 'SQL_RUNTIME_ACTIVATED', 'instanceId': IDENTITY['instanceId'],
                                  'volumeId': VOLUME, 'attemptId': 'attempt', 'generation': 1,
                                  'runtimeLogin': 'recovery_app', 'runtimeSecretVersionId': SECRET['versionId'],
                                  'migratorLogin': 'ABSENT', 'migrations': bootstrap.MIGRATIONS,
                                  'activatedAt': self.journal('runtime.json')['activatedAt']}, result)
                batch, database = self.host.sql_script.call_args.args[1:]
                self.assertEqual('master', database)
                self.assertIn(b"N'Runtime9!" + b'a' * 20 + b"'", batch)
                self.host.secret_value.assert_called_with(SECRET, 'sql-app-password', IDENTITY['accountId'], 'RUNTIME')
                self.host.sql_script.reset_mock()
                self.host.runtime_facts.side_effect = [ACTIVE]
                self.assertEqual(result, self.host.activate_runtime(value, RECEIPT))
                self.host.sql_script.assert_not_called()

    def test_typed_rejections_change_nothing_and_leave_no_journal(self):
        value = runtime_binding('activate-runtime')
        cases = {'APPROVED_SCHEMA_REQUIRED': facts(migrations=bootstrap.MIGRATIONS[:1]),
                 'RUNTIME_PRINCIPAL_NOT_MINIMAL': facts(unexpectedGrants=1, grants=5),
                 'MIGRATOR_LOGIN_ENABLED': facts(migratorLogin='ENABLED'),
                 'APPLICATION_SESSIONS_ACTIVE': facts(sessions=1),
                 'DATABASE_NOT_WRITABLE': facts(updateability='READ_ONLY')}
        for code, observed in cases.items():
            self.host.runtime_facts.side_effect = [observed]
            with self.subTest(code=code), self.assertRaisesRegex(bootstrap.Failed, code):
                self.host.activate_runtime(value, RECEIPT)
        for failure, code in ((bootstrap.Blocked('RUNTIME_SECRET_UNAVAILABLE'), 'RUNTIME_SECRET_UNAVAILABLE'),
                              (bootstrap.Blocked('RUNTIME_SECRET_VERSION_MISMATCH'), 'RUNTIME_SECRET_INVALID'),
                              (ValueError('json'), 'RUNTIME_SECRET_INVALID')):
            self.host.secret_value.side_effect = failure
            with self.subTest(code=code), self.assertRaisesRegex(bootstrap.Failed, code):
                self.host.activate_runtime(value, RECEIPT)
        self.host.secret_value.side_effect = None
        self.host.secret_value.return_value = 'short'
        with self.assertRaisesRegex(bootstrap.Failed, 'RUNTIME_SECRET_INVALID'):
            self.host.activate_runtime(value, RECEIPT)
        self.assertTrue(set(cases) | {'RUNTIME_SECRET_UNAVAILABLE', 'RUNTIME_SECRET_INVALID'} <=
                        set(bootstrap.ACTIVATION_REJECTIONS))
        self.host.sql_script.assert_not_called()
        self.assertIsNone(self.journal('runtime.json'))
        self.host.secret_value.return_value = 'Runtime9!' + 'a' * 20
        self.host.runtime_facts.side_effect = [ACTIVE]
        with self.assertRaisesRegex(bootstrap.Blocked, 'UNMANAGED_RUNTIME_LOGIN'):
            self.host.activate_runtime(value, RECEIPT)

    def test_interrupted_activation_reconciles_from_readback(self):
        value = runtime_binding('activate-runtime')
        bootstrap.journal('runtime.json', {'status': 'STARTED', 'runtimeSecret': SECRET, 'generation': 1})
        self.host.runtime_facts.side_effect = [ACTIVE]
        self.assertEqual('SQL_RUNTIME_ACTIVATED', self.host.activate_runtime(value, RECEIPT)['status'])
        self.host.sql_script.assert_not_called()
        # The atomic batch left nothing behind: the same authorized effect completes once.
        bootstrap.journal('runtime.json', {'status': 'STARTED', 'runtimeSecret': SECRET, 'generation': 1})
        self.host.runtime_admitted.side_effect = [True]
        self.host.runtime_facts.side_effect = [facts(), ACTIVE]
        self.assertEqual('SQL_RUNTIME_ACTIVATED', self.host.activate_runtime(value, RECEIPT)['status'])
        self.host.sql_script.assert_called_once()
        bootstrap.journal('runtime.json', {'status': 'STARTED', 'runtimeSecret': SECRET, 'generation': 1})
        self.host.runtime_admitted.side_effect = None
        self.host.runtime_admitted.return_value = False
        self.host.runtime_facts.side_effect = [ACTIVE]
        with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_RUNTIME_ACTIVATION_UNKNOWN'):
            self.host.activate_runtime(value, RECEIPT)
        self.host.runtime_admitted.return_value = True
        self.host.sql_script.return_value = False
        self.host.runtime_facts.side_effect = [facts()]
        with self.assertRaisesRegex(bootstrap.Unknown, 'SQL_RUNTIME_ACTIVATION_UNKNOWN'):
            self.host.activate_runtime(value, RECEIPT)
        self.assertEqual('STARTED', self.journal('runtime.json')['status'])

    def test_another_secret_version_or_drift_never_reactivates(self):
        value = runtime_binding('activate-runtime')
        bootstrap.journal('runtime.json', {'status': 'ACTIVATED', 'runtimeSecret': dict(SECRET, versionId='c' * 32),
                                           'generation': 1, 'activatedAt': '2026-11-27T15:00:05Z'})
        with self.assertRaisesRegex(bootstrap.Blocked, 'RUNTIME_ACTIVATION_CONFLICT'):
            self.host.activate_runtime(value, RECEIPT)
        bootstrap.journal('runtime.json', {'status': 'ACTIVATED', 'runtimeSecret': SECRET, 'generation': 1,
                                           'activatedAt': '2026-11-27T15:00:05Z'})
        self.host.runtime_facts.side_effect = [facts()]
        with self.assertRaisesRegex(bootstrap.Blocked, 'SQL_RUNTIME_ACTIVATION_DRIFT'):
            self.host.activate_runtime(value, RECEIPT)
        self.host.sql_script.assert_not_called()

    def test_schema_and_activation_report_how_each_run_settled(self):
        self.host.steps = bootstrap.Steps()
        self.host.runtime_facts.side_effect = [EMPTY, facts()]
        self.host.apply_schema(runtime_binding('apply-schema'), RECEIPT)
        self.assertEqual(('EXECUTED', {'preflight', 'schema', 'principal', 'verify'}),
                         (self.host.steps.mode, set(self.host.steps.milliseconds)))
        self.host.steps = bootstrap.Steps()
        self.host.runtime_facts.side_effect = [facts()]
        self.host.apply_schema(runtime_binding('apply-schema'), RECEIPT)
        self.assertEqual(('VERIFIED', {'verify'}), (self.host.steps.mode, set(self.host.steps.milliseconds)))
        self.host.steps = bootstrap.Steps()
        self.host.runtime_facts.side_effect = [facts(), ACTIVE]
        self.host.activate_runtime(runtime_binding('activate-runtime'), RECEIPT)
        self.assertEqual(('EXECUTED', {'secret', 'preflight', 'activation', 'verify', 'admission'}),
                         (self.host.steps.mode, set(self.host.steps.milliseconds)))
        self.host.steps = bootstrap.Steps()
        self.host.runtime_facts.side_effect = [ACTIVE]
        self.host.activate_runtime(runtime_binding('activate-runtime'), RECEIPT)
        self.assertEqual('VERIFIED', self.host.steps.mode)
        bootstrap.journal('runtime.json', {'status': 'STARTED', 'runtimeSecret': SECRET, 'generation': 1})
        self.host.steps = bootstrap.Steps()
        self.host.runtime_facts.side_effect = [ACTIVE]
        self.host.activate_runtime(runtime_binding('activate-runtime'), RECEIPT)
        self.assertEqual(('RECONCILED', {'secret', 'preflight', 'admission'}),
                         (self.host.steps.mode, set(self.host.steps.milliseconds)))

    def test_facts_and_admission_parsing(self):
        host = object.__new__(bootstrap.Host)
        row = ['0', 'ABSENT', 'ABSENT', 'ABSENT', '0', '0', '0', '0', '0', '', '', '', 'READ_WRITE']
        host.sql = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=('|'.join(row) + '\n').encode()))
        self.assertEqual(EMPTY, host.runtime_facts('sa-fixture'))
        self.assertEqual(bootstrap.DATABASE, host.sql.call_args.kwargs['database'])
        host.sql.return_value = subprocess.CompletedProcess([], 0, stdout=b'0|ABSENT\n')
        with self.assertRaisesRegex(bootstrap.Blocked, 'SQL_RUNTIME_FACTS_INVALID'):
            host.runtime_facts('sa-fixture')
        host.run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=b'|'.join([b'0'] * 24 + [b'1', b'1']) + b'\n2\n'))
        self.assertTrue(host.runtime_admitted('Runtime9!' + 'a' * 20))
        args, kwargs = host.run.call_args
        self.assertEqual(('-N', '-F', 'sql.demo.internal', '-U', 'recovery_app'), args[3:8])
        self.assertNotIn('Runtime9!' + 'a' * 20, ' '.join(args))
        self.assertEqual({'SQLCMDPASSWORD': 'Runtime9!' + 'a' * 20}, kwargs['env'])
        for stdout, code in ((b'|'.join([b'1'] + [b'0'] * 23 + [b'1', b'1']) + b'\n2\n', 0),
                             (b'|'.join([b'0'] * 24 + [b'1', b'0']) + b'\n2\n', 0), (b'', 1)):
            host.run.return_value = subprocess.CompletedProcess([], code, stdout=stdout)
            self.assertFalse(host.runtime_admitted('Runtime9!' + 'a' * 20))


class HostTimingTests(unittest.TestCase):
    """Step durations and the settled mode of one command; never output, SQL or secrets."""

    def test_steps_are_monotonic_bounded_and_carry_native_stages(self):
        steps = bootstrap.Steps()
        start = bootstrap.time.monotonic()
        steps.add('storage', start - 1.5, start)
        steps.add('storage', start - 0.5, start)
        steps.add('device', start + 1, start)
        steps.stages['restore'] = 250
        value = steps.receipt()
        self.assertEqual({'storage': 2000, 'device': 0}, value['stepsMs'])
        self.assertEqual(({'restore': 250}, 'EXECUTED'), (value['databaseStagesMs'], value['mode']))
        self.assertRegex(value['startedAt'], r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$')
        sys.path[:0] = [str(IMAGE.parent / 'recovery'), str(IMAGE.parent / 'storage')]
        try:
            import recovery_aws
        finally:
            del sys.path[:2]
        self.assertEqual(value, recovery_aws.host_timings(value))

    def test_native_stages_accept_only_bounded_integers(self):
        def result(stdout):
            return subprocess.CompletedProcess([], 0, stdout=stdout)
        valid = json.dumps({'Status': 'RESTORED_CHECKDB_READABLE', 'Rows': 3,
                            'StagesMs': {'download': 1200, 'restore': 3400}}).encode()
        self.assertEqual({'download': 1200, 'restore': 3400}, bootstrap.native_stages(result(b'warmup\n' + valid)))
        for stdout in (b'', b'not json', json.dumps({'StagesMs': {'bad name': 1, 'restore': -1, 'checkdb': 'x'}}).encode(),
                       json.dumps({'StagesMs': {str(index): index for index in range(20)}}).encode()):
            self.assertEqual({}, bootstrap.native_stages(result(stdout)))
        host = object.__new__(bootstrap.Host)
        host.steps, host.sql_user, host.remaining = bootstrap.Steps(), SimpleNamespace(pw_uid=0, pw_gid=0), Mock(return_value=9)
        host.run = Mock(return_value=result(valid))
        self.assertTrue(host.native('restore', 'fixture', {}, {'manifestKey': 'k', 'manifestVersion': 'v'}))
        host.native('verify-database-layout', 'fixture', {}, {})
        self.assertEqual({'download': 2400, 'restore': 6800}, host.steps.stages)


if __name__ == '__main__':
    unittest.main()
