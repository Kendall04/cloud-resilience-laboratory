"""Test the composed SSM program using local host and systemd doubles."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[2] / "terraform/infra/security"
HOST = {"__name__": "host_test"}
for name in ("sql-host-observation.py", "sql-host-service-start.py", "sql-host-reboot.py"):
    path = ROOT / name
    exec(compile(path.read_text(), str(path), "exec"), HOST)

IDENTITY = {"instanceId": "i-0123456789abcdef0", "provisioningId": "bootstrap-primary",
            "dataVolumeId": "vol-2123456789abcdef0"}
CONFIG = {"Database": "demodb", "Bucket": "backup-bucket", "Prefix": "dev",
          "StagingDirectory": "/var/opt/mssql/backup/v2"}
OWNER = {**CONFIG, "SchemaVersion": 1}
NOW = 1800000000
OLD_BOOT = "01234567-1111-4def-8123-0123456789ab"


class HostServiceStartTests(unittest.TestCase):
    def setUp(self):
        self.locks = []
        self.control = Mock()
        self.control.stat.return_value.st_uid = 1001
        self.control = FakeControl(self.control)
        stack = self.enterContext(ExitStack())
        self.command = stack.enter_context(patch.object(HOST["subprocess"], "run"))
        self.clock = stack.enter_context(patch.object(HOST["time"], "time", return_value=NOW))
        self.storage = Mock(return_value=IDENTITY)
        self.backup = Mock(return_value="idle")
        self.unit = Mock(side_effect=["inactive", "inactive", "active"])
        self.idle = Mock(return_value=True)
        stack.enter_context(patch.dict(HOST, {
            "storage": self.storage, "root_file": Mock(), "read_json": Mock(side_effect=[CONFIG, OWNER]),
            "unit": self.unit, "backup": self.backup, "service_job_idle": self.idle,
            "host_lock": self.hold, "backup_control": Mock(return_value=self.control),
        }))

    @contextmanager
    def hold(self, path, uid):
        self.locks.append((path.name, uid))
        try:
            yield 70 + len(self.locks)
        finally:
            self.locks.pop()

    def test_start_only_on_stopped_service_while_holding_both_existing_locks(self):
        def start(args, **options):
            self.assertEqual([("operation.lock", 0), ("job.lock", 1001)], self.locks)
            self.assertEqual(("/usr/bin/systemctl", "--job-mode=fail", "start", "mssql-server.service"), tuple(args))
            self.assertEqual((71, 72), options["pass_fds"])
            return Mock(returncode=0)

        self.command.side_effect = start
        self.assertEqual(("started", "service-active"), HOST["start_sql"](IDENTITY, NOW + 40))
        self.assertEqual([], self.locks)
        self.command.assert_called_once()

    def test_already_running_releases_without_systemctl_start(self):
        self.unit.side_effect = ["inactive", "active"]
        self.assertEqual(("already-running", "service-already-active"), HOST["start_sql"](IDENTITY, NOW + 40))
        self.command.assert_not_called()

    def test_wrong_mount_inhibited_backup_or_in_flight_service_job_block_start(self):
        for target, value, reason in (
            (self.storage, {**IDENTITY, "dataVolumeId": "wrong"}, "storage-unverified"),
            (self.backup, "inhibited", "backup-not-idle"),
            (self.idle, False, "service-state-unconfirmed"),
        ):
            with self.subTest(reason=reason):
                previous = target.return_value
                target.return_value = value
                self.unit.side_effect = ["inactive", "inactive", "active"]
                HOST["read_json"].side_effect = [CONFIG, OWNER]
                self.assertEqual(("blocked", reason), HOST["start_sql"](IDENTITY, NOW + 40))
                target.return_value = previous
        self.command.assert_not_called()

    def test_conflicting_bootstrap_lock_or_missed_deadline_blocks_start(self):
        with patch.dict(HOST, {"host_lock": Mock(side_effect=BlockingIOError)}):
            self.assertEqual(("blocked", "host-exclusion-unconfirmed"), HOST["start_sql"](IDENTITY, NOW + 40))
        self.clock.side_effect = [NOW, NOW, NOW + 41]
        self.assertEqual(("blocked", "dispatch-window-closed"), HOST["start_sql"](IDENTITY, NOW + 40))
        self.command.assert_not_called()

    def test_start_timeout_is_unknown_and_known_failure_requires_no_queued_job(self):
        self.command.side_effect = subprocess.TimeoutExpired("systemctl", 22)
        self.unit.side_effect = ["inactive", "inactive", "activating"]
        self.assertEqual(("unknown", "systemd-result-unconfirmed"), HOST["start_sql"](IDENTITY, NOW + 40))
        self.unit.side_effect = ["inactive", "inactive", "failed"]
        HOST["read_json"].side_effect = [CONFIG, OWNER]
        self.command.side_effect = None
        self.command.return_value = Mock(returncode=1)
        self.assertEqual(("start-failed", "service-start-failed"), HOST["start_sql"](IDENTITY, NOW + 40))

    def test_timed_out_client_with_settled_active_unit_can_be_verified(self):
        self.command.side_effect = subprocess.TimeoutExpired("systemctl", 22)
        self.assertEqual(("started", "service-active"), HOST["start_sql"](IDENTITY, NOW + 40))

    def test_guest_reboot_enqueues_gracefully_under_both_locks(self):
        def reboot(args, **options):
            self.assertEqual([("operation.lock", 0), ("job.lock", 1001)], self.locks)
            self.assertEqual(["/usr/bin/systemctl", "--no-wall", "reboot"], args)
            self.assertEqual((71, 72), options["pass_fds"])
            return Mock(returncode=0)

        self.command.side_effect = reboot
        with patch.dict(HOST, {"boot_id": Mock(return_value=OLD_BOOT)}):
            self.assertEqual(("queued", "reboot-enqueued"), HOST["reboot_sql_host"](IDENTITY, OLD_BOOT, NOW + 40))
        self.idle.assert_called_once_with("reboot.target", "shutdown.target")
        self.command.assert_called_once()

    def test_delayed_reboot_refuses_a_new_boot_or_a_resumed_service(self):
        with patch.dict(HOST, {"boot_id": Mock(return_value=None)}):
            self.assertEqual(("blocked", "boot-changed"), HOST["reboot_sql_host"](IDENTITY, OLD_BOOT, NOW + 40))
        self.unit.side_effect = ["inactive", "active"]
        HOST["read_json"].side_effect = [CONFIG, OWNER]
        self.assertEqual(("blocked", "service-state-unconfirmed"), HOST["reboot_sql_host"](IDENTITY, OLD_BOOT, NOW + 40))
        self.command.assert_not_called()


class FakeControl:
    def __init__(self, control):
        self.control = control

    def __truediv__(self, name):
        return Path("/mock-backup/control") / name

    def stat(self):
        return self.control.stat()
