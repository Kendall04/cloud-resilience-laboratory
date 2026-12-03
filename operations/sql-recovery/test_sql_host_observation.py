"""Offline tests for the read-only SSM observation."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[2] / "terraform/infra/security/sql-host-observation.py"
spec = importlib.util.spec_from_file_location("sql_host_observation", SCRIPT)
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


class HostObservationTests(unittest.TestCase):
    def test_only_public_active_certificate_expiry_is_returned(self):
        leaf = host.TLS_ROOT / ("pairs/" + "a" * 64) / "server.crt"
        stat = Mock(st_uid=0, st_size=700)
        with (patch.object(Path, "is_symlink", return_value=True), patch.object(Path, "lstat", return_value=stat),
              patch.object(Path, "stat", return_value=stat), patch.object(host, "root_file") as verify,
              patch.object(host.os, "readlink", return_value="pairs/" + "a" * 64),
              patch.object(host.subprocess, "run", return_value=Mock(
                  stdout="notAfter=Apr  1 00:00:00 2027 GMT\nsha256 Fingerprint=" + ":".join(["AB"] * 32))) as command):
            result = host.certificate_expiry()
            verify.assert_called_once_with(leaf)
            self.assertEqual(["/usr/bin/openssl", "x509", "-in", str(leaf), "-noout", "-enddate", "-sha256",
                              "-fingerprint"], command.call_args.args[0])
        self.assertEqual({"notAfter": "2027-04-01T00:00:00+00:00", "sha256": "ab" * 32}, result)

    def test_certificate_observation_requires_bound_mount_and_stable_pointer(self):
        with (patch.object(Path, "is_symlink", return_value=True), patch.object(Path, "lstat", return_value=Mock(st_uid=0)),
              patch.object(host.os, "readlink", return_value="../../foreign"),
              patch.object(host.subprocess, "run") as command):
            self.assertIsNone(host.certificate_expiry())
            command.assert_not_called()
        with (patch.object(host, "storage", return_value=None), patch.object(host, "unit", return_value=None),
              patch.object(host, "service_job_idle", return_value=True), patch.object(host, "boot_id", return_value=None),
              patch.object(host, "backup_attempt", return_value=None), patch.object(host, "certificate_expiry") as expiry):
            self.assertIsNone(host.observe(include_certificate=True)["certificate"])
            expiry.assert_not_called()

    def test_systemd_observation_is_read_only_and_bound_to_expected_units(self):
        with (patch.object(host.subprocess, "run") as command, patch.object(host, "backup", return_value="idle"),
              patch.object(host, "service_job_idle", return_value=True), patch.object(host, "storage", return_value=None),
              patch.object(host, "boot_id", return_value=None), patch.object(host, "backup_attempt", return_value=None)):
            command.return_value = Mock(stdout="LoadState=loaded\nActiveState=inactive\n")
            observed = host.observe()
        self.assertEqual(observed, {"schema": "sql-host-observation.v2", "sqlService": "stopped", "backup": "idle",
                                    "backupAttempt": None, "serviceJobIdle": True, "storage": None, "bootId": None})
        for call, name in zip(command.call_args_list, ("mssql-server.service", "sql-backup.service"), strict=True):
            self.assertEqual(call.args[0],
                ["/usr/bin/systemctl", "show", "--property=LoadState", "--property=ActiveState", name])
            self.assertEqual(call.kwargs["timeout"], 2)

    def test_oneshot_pending_and_failed_backup_evidence_blocks_a_restart(self):
        self.assertEqual(host.backup("activating"), "running")
        self.assertEqual(host.backup(None), "unknown")
        with tempfile.TemporaryDirectory(prefix="sql-host-observation-") as temporary:
            root = Path(temporary)
            staging = root / "native"
            control = staging / ".service"
            control.mkdir(parents=True)
            with patch.object(host, "BACKUPS", root), patch.object(host, "read_json") as read:
                read.side_effect = [{"StagingDirectory": str(staging)}, {"Status": "UNKNOWN"}]
                self.assertEqual(host.backup("inactive"), "uncertain")
                read.side_effect = [{"StagingDirectory": str(staging)}, {}]
                self.assertEqual(host.backup("inactive"), "unknown")
                read.side_effect = [{"StagingDirectory": str(staging)}, {"Status": "REMOTE_VERIFIED_CLEANUP_VERIFIED"}]
                self.assertEqual(host.backup("inactive"), "idle")
                for previous, expected in (("REMOTE_VERIFIED_CLEANUP_VERIFIED", "idle"), (None, "idle"),
                                           ("UNKNOWN", "uncertain"), ("FAILED_OR_UNCONFIRMED", "uncertain")):
                    read.side_effect = [{"StagingDirectory": str(staging)},
                                        {"Status": "OPERATOR_RESUMED", "PreviousOutcome": previous}]
                    self.assertEqual(host.backup("inactive"), expected, previous)
                read.side_effect = [{"StagingDirectory": str(staging)}, {"Status": "OPERATOR_RESUMED"}]
                self.assertEqual(host.backup("inactive"), "unknown")
                (control / "inhibited.json").write_text("{}")
                read.side_effect = [{"StagingDirectory": str(staging)}]
                self.assertEqual(host.backup("inactive"), "inhibited")

    def test_last_backup_attempt_is_reported_only_when_well_formed(self):
        staging = {"StagingDirectory": "/var/opt/mssql/backup/native"}
        attempt = {"Id": "a" * 32, "Stage": "FAILED", "Utc": "2026-11-28T10:00:00+00:00", "Code": "S3_PUT_FAILED"}
        with patch.object(host, "read_json", side_effect=[attempt]):
            self.assertEqual({"id": "a" * 32, "stage": "FAILED", "code": "S3_PUT_FAILED",
                              "utc": "2026-11-28T10:00:00+00:00"}, host.backup_attempt(staging))
        with patch.object(host, "read_json", side_effect=FileNotFoundError()):
            self.assertIsNone(host.backup_attempt(staging))
        for changed in ({"Stage": "DONE"}, {"Id": "not-a-run"}, {"Code": "lower case"}, {"Utc": 5}):
            with patch.object(host, "read_json", side_effect=[dict(attempt, **changed)]):
                self.assertEqual("unknown", host.backup_attempt(staging))
        self.assertEqual("unknown", host.backup_attempt({"StagingDirectory": "/var/opt/mssql/backup/../foreign"}))

    def test_missing_or_foreign_backup_metadata_cannot_prove_idle(self):
        with patch.object(host, "read_json", side_effect=PermissionError):
            self.assertEqual(host.backup("inactive"), "unknown")
        with patch.object(host, "read_json", return_value={"StagingDirectory": "/var/opt/mssql/backup/../foreign"}):
            self.assertEqual(host.backup("inactive"), "unknown")


if __name__ == "__main__":
    unittest.main()
