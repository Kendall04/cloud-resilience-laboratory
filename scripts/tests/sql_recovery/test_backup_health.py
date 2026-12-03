"""Backup Health against the restore reader's exact-version checks, with a fake S3 and registry."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

from test_authority_contract import TABLE
from scripts.sql_recovery.authority import (
    EffectIntent, EffectReceipt, EffectResult, WriterIdentity, WriterState,
)
from scripts.sql_recovery.backup_health import HEALTH_KEY, BackupHealth
from scripts.sql_recovery.monitor import Monitor, attr

PREFIX = "arn:aws:states:us-east-1:111122223333:execution:demo-dev-sql-incident-coordinator:"
WRITER = WriterIdentity("i-" + "1" * 17, "us-east-1a", "bootstrap-original", "vol-" + "2" * 17, "vol-" + "3" * 17)
ACTIVATED = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
NOW = datetime(2026, 11, 27, 15, 0, tzinfo=timezone.utc)


class Conflict(Exception):
    response = {"Error": {"Code": "TransactionCanceledException"},
                "CancellationReasons": [{"Code": "ConditionalCheckFailed"}]}


class Registry:
    """The authority table rows that Backup Health and the monitor's notices write."""

    def __init__(self):
        self.rows, self.revision = {}, 1

    def get_item(self, **arguments):
        return {"Item": self.rows.get(attr(arguments["Key"], "writer_key"), {})}

    def put_item(self, Item, ConditionExpression=None, **_):
        name = attr(Item, "writer_key")
        if ConditionExpression and name in self.rows:
            raise Conflict()
        self.rows[name] = Item

    def transact_write_items(self, TransactItems):
        for request in TransactItems:
            check = request.get("ConditionCheck")
            if check and check["ExpressionAttributeValues"][":writer"]["N"] != str(self.revision):
                raise Conflict()
        for request in TransactItems:
            if "Put" in request:
                self.put_item(**request["Put"])


class BackupHealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        storage = Path(os.environ.get("SQL_STORAGE_ADAPTER_TEST_ROOT") or
                       Path(__file__).resolve().parents[3] / "operations" / "sql-backup") / "storage"
        sys.path.insert(0, str(storage))
        cls.addClassCleanup(sys.path.remove, str(storage))
        import test_sql_backups
        cls.fixture = test_sql_backups

    def setUp(self):
        self.now = NOW
        self.s3 = self.fixture.FakeS3()
        self.db = Registry()
        self.state = WriterState(1, WRITER, generation=4, authority_version=7, activated_at=int(ACTIVATED.timestamp()))
        self.store = SimpleNamespace(client=self.db, table_arn=TABLE, load=lambda: self.state,
                                     load_lifecycle=lambda: None)
        self.monitor = Monitor(self.store, None, PREFIX, lambda: self.now.timestamp())
        self.observation = {"backup": "idle", "backupAttempt": None}
        self.metrics = []
        self.health = BackupHealth(self.store, self.monitor, self.s3, lambda state: self.fixture.STORE,
                                   lambda: self.now.timestamp(), observe_host=lambda writer: self.observation,
                                   emit=lambda line: self.metrics.append(json.loads(line)))

    def check(self):
        return self.health.check()

    def unhealthy(self):
        return self.metrics[-1]["BackupUnhealthy"]

    def row(self):
        return json.loads(attr(self.db.rows[HEALTH_KEY], "report"))

    def publish(self, minutes_ago, **changes):
        return self.fixture.FakeS3.publish(self.s3, self.now - timedelta(minutes=minutes_ago), **changes)

    def notices(self):
        return sorted(attr(row, "code") for name, row in self.db.rows.items() if name.startswith("sql-monitor-notice#"))

    def test_a_recent_verified_copy_is_healthy_and_recorded_with_its_exact_identity(self):
        key, version = self.publish(30)
        report = self.check()
        self.assertEqual(("healthy", "BACKUP_FRESH"), (report["status"], report["code"]))
        point = self.row()["verifiedPoint"]
        self.assertEqual((key, version, 4), (point["manifestKey"], point["manifestVersion"], point["generation"]))
        self.assertEqual({"backupVersion", "sha256", "bytes", "backupKeyArn"} <= set(point), True)
        self.assertFalse(self.row()["restoreDemonstrated"])
        self.assertEqual((0, 1800), (self.unhealthy(), self.metrics[-1]["BackupAgeSeconds"]))
        self.assertEqual([], self.notices())

    def test_an_explicit_producer_failure_is_an_early_notice_once_per_attempt(self):
        self.publish(30)
        self.observation["backupAttempt"] = {"id": "f" * 32, "stage": "FAILED", "code": "S3_PUT_FAILED",
                                             "utc": "2026-11-27T14:55:00+00:00"}
        report = self.check()
        # The last copy is still fresh, so the state stays healthy while the failure is reported at once.
        self.assertEqual("healthy", report["status"])
        self.assertEqual("BACKUP_PRODUCER_FAILED_S3_PUT_FAILED", report["notice"]["code"])
        self.assertNotIn("notice", self.check())
        self.assertEqual(["BACKUP_PRODUCER_FAILED_S3_PUT_FAILED"], self.notices())

    def test_an_attempt_that_outlives_its_deadline_is_reported(self):
        self.publish(30)
        self.observation["backupAttempt"] = {"id": "e" * 32, "stage": "STARTED", "code": None,
                                             "utc": "2026-11-27T14:30:00+00:00"}
        self.assertEqual("BACKUP_PRODUCER_OVERRUN", self.check()["notice"]["code"])

    def test_an_incomplete_or_corrupt_copy_never_updates_the_verified_point(self):
        good, _ = self.publish(150)
        bad, _ = self.publish(20, Sha256="0" * 64)
        unpublished = self.fixture.STORE.runs() + "c" * 32 + "/database.bak"
        self.s3.objects[unpublished] = [{"VersionId": "orphan", "Body": b"x", "Checksum": None, "Modified": self.now}]
        report = self.check()
        self.assertEqual(("invalid", "BACKUP_COPY_INVALID"), (report["status"], report["code"]))
        self.assertEqual(good, report["verifiedPoint"]["manifestKey"])
        self.assertEqual(1, self.unhealthy())
        self.assertEqual(["BACKUP_COPY_INVALID"], self.notices())
        self.assertNotIn(bad, json.dumps(report["verifiedPoint"]))

    def test_a_producer_that_stopped_entirely_is_detected_from_s3_alone(self):
        self.publish(170)
        self.observation = None  # SSM, the host and the timer are all gone.
        report = self.check()
        self.assertEqual(("stale", "BACKUP_STALE"), (report["status"], report["code"]))
        self.assertEqual(1, self.unhealthy())
        self.assertEqual("unknown", report["producer"]["unit"])

    def test_access_and_transport_errors_are_unknown_never_healthy_nor_absent(self):
        self.publish(30)
        for failure, code in ((("list_object_versions", "AccessDenied"), "BACKUP_LIST_DENIED"),
                              (("get_object", "AccessDenied"), "BACKUP_READ_DENIED"),
                              (("get_object", "KMS.AccessDeniedException"), "BACKUP_KMS_UNAVAILABLE"),
                              (("head_object", "InternalError"), "BACKUP_INVENTORY_UNCONFIRMED")):
            with self.subTest(code=code):
                self.s3.errors = {failure[0]: failure[1]}
                report = self.check()
                self.assertEqual(("unknown", code), (report["status"], report["code"]))
                self.assertEqual(1, self.unhealthy())
        self.s3.errors = {}
        self.assertEqual("healthy", self.check()["status"])

    def test_only_the_active_generation_and_lineage_count_after_a_promotion(self):
        self.publish(30)  # The previous writer's copy, generation 4.
        promoted = WriterIdentity("i-" + "4" * 17, "us-east-1b", "bootstrap-replacement", "vol-" + "5" * 17,
                                  "vol-" + "6" * 17)
        self.state = WriterState(2, promoted, generation=5, authority_version=9,
                                 activated_at=int((NOW - timedelta(minutes=20)).timestamp()))
        self.db.revision = 2
        report = self.check()
        self.assertEqual(("awaiting", "BACKUP_FIRST_PENDING"), (report["status"], report["code"]))
        self.assertNotIn("verifiedPoint", report)
        self.assertEqual(0, self.unhealthy())
        self.now += timedelta(hours=3)
        self.assertEqual(("stale", "BACKUP_FIRST_MISSING"), (self.check()["status"], self.check()["code"]))
        new_writer = self.fixture.WriterLineage(5, promoted.instance_id, promoted.provisioning_id,
                                                promoted.data_volume_id,
                                                datetime.fromtimestamp(self.state.activated_at, timezone.utc))
        self.publish(10, writer=new_writer)
        self.assertEqual("healthy", self.check()["status"])

    def test_an_authorized_pause_is_quiet_only_within_its_allowance(self):
        self.publish(150)
        intent = EffectIntent(1, "pause-sql-backups", WRITER, 4, "a" * 64)
        self.state = WriterState(1, WRITER, generation=4, authority_version=7, activated_at=self.state.activated_at,
                                 last_effect=EffectReceipt(7, intent, EffectResult.APPLIED, None, "b" * 64))
        report = self.check()
        self.assertEqual(("paused", "BACKUP_PAUSED_AUTHORIZED"), (report["status"], report["code"]))
        self.assertEqual(0, self.unhealthy())
        self.now += timedelta(minutes=40)
        report = self.check()
        self.assertEqual(("stale", "BACKUP_PAUSE_EXCEEDED"), (report["status"], report["code"]))
        self.assertEqual(1, self.unhealthy())

    def test_a_pause_longer_than_its_allowance_stays_unhealthy_until_a_new_copy(self):
        self.publish(150)
        intent = EffectIntent(1, "pause-sql-backups", WRITER, 4, "a" * 64)
        self.state = WriterState(1, WRITER, generation=4, authority_version=7, activated_at=self.state.activated_at,
                                 last_effect=EffectReceipt(7, intent, EffectResult.APPLIED, None, "b" * 64))
        # Past the recent window the copy is found across the retention, so the pause never looks healthy again.
        for hours in (1, 3, 12, 60):
            self.now = NOW + timedelta(hours=hours)
            report = self.check()
            self.assertEqual(("stale", "BACKUP_PAUSE_EXCEEDED"), (report["status"], report["code"]), hours)
            self.assertEqual((1, 150 * 60 + hours * 3600), (self.unhealthy(), report["verifiedPoint"]["ageSeconds"]))

    def test_a_stopped_producer_reports_its_last_copy_however_old(self):
        self.publish(30)
        self.now += timedelta(hours=8, minutes=30)
        report = self.check()
        self.assertEqual(("stale", "BACKUP_STALE", 9 * 3600),
                         (report["status"], report["code"], report["verifiedPoint"]["ageSeconds"]))

    def test_a_corrupt_newest_copy_is_reported_even_while_an_older_one_is_fresh(self):
        self.publish(40)
        self.publish(10, Sha256="0" * 64)
        report = self.check()
        self.assertEqual(("healthy", 0), (report["status"], self.unhealthy()))
        self.assertEqual(1, len(report["invalidRuns"]))
        self.assertEqual(["BACKUP_COPY_INVALID"], self.notices())
        self.check()
        self.assertEqual(["BACKUP_COPY_INVALID"], self.notices())
        # A second corrupt copy is reported on its own; the first one is never reported again.
        self.publish(5, Sha256="1" * 64)
        self.check()
        self.check()
        self.assertEqual(["BACKUP_COPY_INVALID", "BACKUP_COPY_INVALID"], self.notices())

    def test_a_copy_beyond_the_bounded_lookback_reads_as_missing(self):
        self.publish(30)
        self.now += timedelta(hours=80)
        report = self.check()
        self.assertEqual(("stale", "BACKUP_MISSING"), (report["status"], report["code"]))
        self.assertNotIn("verifiedPoint", report)

    def test_a_new_valid_copy_restores_health(self):
        self.publish(170)
        self.assertEqual("stale", self.check()["status"])
        self.publish(5)
        self.assertEqual(("healthy", 0), (self.check()["status"], self.unhealthy()))

    def test_an_empty_lab_is_quiet_and_a_changed_writer_discards_the_check(self):
        self.state = None
        self.assertEqual({"status": "inactive"}, self.check())
        self.assertEqual(0, self.unhealthy())
        self.assertNotIn(HEALTH_KEY, self.db.rows)
        self.state = WriterState(1, WRITER, generation=4, authority_version=7, activated_at=int(ACTIVATED.timestamp()))
        self.publish(30)
        self.db.revision = 2  # A promotion committed between the read and the write.
        metrics = len(self.metrics)
        self.assertEqual({"status": "writerChanged"}, self.check())
        self.assertEqual(metrics, len(self.metrics))

    def test_metrics_use_embedded_metric_format_on_the_existing_log(self):
        self.publish(30)
        self.check()
        document = self.metrics[-1]["_aws"]["CloudWatchMetrics"][0]
        self.assertEqual(("DemoDev/SqlRecovery", [["Environment"]]), (document["Namespace"], document["Dimensions"]))
        self.assertEqual({"BackupUnhealthy", "BackupAgeSeconds"}, {metric["Name"] for metric in document["Metrics"]})


if __name__ == "__main__":
    unittest.main()
