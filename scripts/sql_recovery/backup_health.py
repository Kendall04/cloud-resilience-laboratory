"""Backup Health: whether the active writer has a recent, verified and restorable backup.

A scheduled check of the existing coordinator monitor reads S3 with the same exact-version reader that a
restore uses, so a point counts only when its manifest (schema 2), writer lineage, object versions, length,
SHA-256 and KMS key all verify. It never trusts a timer, a SQL command or the mere presence of an object.

The producer's own last attempt, read through the existing host observation, gives an early signal for an
explicit failure or an overrun. A CloudWatch metric and its alarm report the state and its recovery through
the existing SNS topic, including when no check reports at all. Backup Health only observes: it never
pauses the producer, replaces or promotes a writer.
"""

from datetime import datetime, timedelta, timezone
import json
import re

from .dynamodb import key
from .maintenance import TlsMaintenance
from .monitor import conditional

HEALTH_KEY = "sql-backup-health"
METRIC_NAMESPACE = "DemoDev/SqlRecovery"
UNHEALTHY = {"stale", "invalid", "unknown"}
ACCESS = {"BACKUP_READ_DENIED", "BACKUP_KMS_UNAVAILABLE"}
# Rejections that say nothing about the integrity of a copy of this writer.
NOT_INTEGRITY = {"BACKUP_TOO_OLD", "BACKUP_OUTSIDE_WRITER_WINDOW", "BACKUP_WRITER_LINEAGE_MISMATCH",
                 "BACKUP_NOT_PUBLISHED"}
# The wrapper allows a job ten minutes plus its own margin; a start older than this has overrun.
OVERRUN_SECONDS = 900
RETENTION_MARGIN = timedelta(hours=24)
# How far back an older copy is still looked for when the recent window has none; older reads as missing.
OLDER_LOOKBACK = timedelta(hours=72)


def utc_text(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class BackupHealth:
    def __init__(self, store, monitor, s3, backup_store, clock, *, observe_host, stale_seconds=7200,
                 pause_allowance_seconds=3600, emit=print):
        # backup_store(state) binds the producer's public configuration for the writer's location.
        self.store, self.monitor, self.s3, self.backup_store, self.clock = store, monitor, s3, backup_store, clock
        self.observe_host, self.emit = observe_host, emit
        self.stale, self.allowance = stale_seconds, pause_allowance_seconds
        self.db, self.table = monitor.db, monitor.table

    def metric(self, unhealthy, age):
        """CloudWatch Embedded Metric Format in the function log: no new client or permission."""
        metrics = [{"Name": "BackupUnhealthy", "Unit": "Count"}]
        values = {"BackupUnhealthy": int(unhealthy)}
        if age is not None:
            metrics.append({"Name": "BackupAgeSeconds", "Unit": "Seconds"})
            values["BackupAgeSeconds"] = int(age)
        self.emit(json.dumps({"_aws": {"Timestamp": int(self.clock() * 1000), "CloudWatchMetrics": [
            {"Namespace": METRIC_NAMESPACE, "Dimensions": [["Environment"]], "Metrics": metrics}]},
            "Environment": "dev", **values}, separators=(",", ":")))

    def check(self):
        from sql_backups import BackupRejected, WriterLineage, discover_recovery_backups

        state = self.store.load()
        if state is None or state.lifecycle in {"retiring", "retired"}:
            # Nothing to protect: an empty or retired lab reports healthy so the alarm stays quiet.
            self.metric(False, None)
            return {"status": "inactive"}
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        writer = state.writer
        activated = datetime.fromtimestamp(state.activated_at, timezone.utc)
        lineage = WriterLineage(state.generation, writer.instance_id, writer.provisioning_id, writer.data_volume_id,
                                activated)
        points, rejected, code = [], {}, None
        try:
            backups = self.backup_store(state)
            retained = timedelta(days=backups.retention_days) - RETENTION_MARGIN
            recent = min(timedelta(seconds=self.stale + self.allowance + 3600), retained)
            points, rejected = discover_recovery_backups(self.s3, backups, lineage, now=now, max_age=recent)
            older = min(OLDER_LOOKBACK, retained)
            if not points:
                # The newest copy can be older than the recent window: look further back, bounded so the check
                # stays well within the function timeout, and report its real age instead of no copy at all.
                points, earlier = discover_recovery_backups(self.s3, backups, lineage, now=now, max_age=older)
                rejected = {**{run: reason for run, reason in earlier.items() if reason in ACCESS}, **rejected}
        except BackupRejected as error:
            code = str(error)
        except Exception as error:
            denied = (getattr(error, "response", None) or {}).get("Error", {}).get("Code") == "AccessDenied"
            code = "BACKUP_LIST_DENIED" if denied else "BACKUP_INVENTORY_UNCONFIRMED"
        access = sorted(ACCESS & set(rejected.values()))
        code = code or (access[0] if access else None)
        invalid = sorted(run for run, reason in rejected.items() if reason not in NOT_INTEGRITY | ACCESS)
        newest = points[0] if points else None
        age = int((now - newest.started_at).total_seconds()) if newest else None
        paused = TlsMaintenance.resume_owed(state)
        since_activation = (now - activated).total_seconds()
        # A pause is authorized only while the protection it interrupts is still recent: the newest copy, or
        # the writer's activation while it has none yet. A longer pause is a loss of protection like any other.
        exposure = age if newest else since_activation
        if code:
            status = "unknown"
        elif newest and age <= self.stale:
            status, code = "healthy", "BACKUP_FRESH"
        elif paused and exposure <= self.stale + self.allowance:
            status, code = "paused", "BACKUP_PAUSED_AUTHORIZED"
        elif newest is None and since_activation <= self.stale:
            status, code = "awaiting", "BACKUP_FIRST_PENDING"
        elif invalid:
            status, code = "invalid", "BACKUP_COPY_INVALID"
        else:
            status = "stale"
            code = ("BACKUP_PAUSE_EXCEEDED" if paused else "BACKUP_STALE" if newest else
                    "BACKUP_FIRST_MISSING" if since_activation <= older.total_seconds() else "BACKUP_MISSING")
        observation = self.observe_host(writer) or {}
        producer = {"unit": observation.get("backup", "unknown"), "lastAttempt": observation.get("backupAttempt")}
        report = {"status": status, "code": code, "writerGeneration": state.generation,
                  "checkedAt": utc_text(now), "thresholdSeconds": self.stale, "producer": producer,
                  # Stored integrity verified by the producer and S3; a restore is only demonstrated by recovery.
                  "restoreDemonstrated": False}
        if newest:
            report["verifiedPoint"] = {
                "manifestKey": newest.manifest_key, "manifestVersion": newest.manifest_version,
                "backupKey": newest.backup_key, "backupVersion": newest.backup_version, "sha256": newest.sha256,
                "bytes": newest.bytes, "startedAt": utc_text(newest.started_at),
                "completedAt": utc_text(newest.completed_at), "ageSeconds": age, "generation": newest.generation,
                "sqlVersion": newest.sql_version, "backupKeyArn": backups.backup_key_arn}
        if invalid:
            report["invalidRuns"] = {run: rejected[run] for run in invalid[:5]}
        if not self.save(state, report):
            return {"status": "writerChanged"}
        self.metric(status in UNHEALTHY, age)
        notice = self.signal(state, producer["lastAttempt"], status, invalid, now)
        if notice:
            report["notice"] = notice
        return report

    def signal(self, state, attempt, status, invalid, now):
        """One early notice per failed or overrun attempt and per invalid copy; state changes use the alarm."""
        if isinstance(attempt, dict) and re.fullmatch(r"[0-9a-f]{32}", str(attempt.get("id"))):
            if attempt.get("stage") == "FAILED":
                return self.monitor.notice(f"BACKUP_PRODUCER_FAILED_{attempt.get('code') or 'UNSPECIFIED'}",
                                           [state.generation, attempt["id"]], writer_revision=state.revision)
            started = attempt.get("utc")
            if attempt.get("stage") == "STARTED" and isinstance(started, str):
                try:
                    begun = datetime.fromisoformat(started.replace("Z", "+00:00"))
                except ValueError:
                    begun = None
                if begun and begun.utcoffset() is not None and (now - begun).total_seconds() > OVERRUN_SECONDS:
                    return self.monitor.notice("BACKUP_PRODUCER_OVERRUN", [state.generation, attempt["id"]],
                                               writer_revision=state.revision)
        for run in invalid:
            # A recent copy that failed verification is reported once, even while an older one is still fresh;
            # one new notice per check, the others on the following checks.
            notice = self.monitor.notice("BACKUP_COPY_INVALID", [state.generation, run], writer_revision=state.revision)
            if notice:
                return notice
        return None

    def save(self, state, report):
        """The health row belongs to the writer it describes; a writer change discards it."""
        row = {**key(HEALTH_KEY), "checked_epoch": {"N": str(int(self.clock()))},
               "writer_scope": {"S": f"{state.generation}:{state.writer.instance_id}"},
               "status": {"S": report["status"]}, "report": {"S": json.dumps(report, separators=(",", ":"))}}
        try:
            self.db.transact_write_items(TransactItems=[self.monitor.writer_check(state.revision), {"Put": {
                "TableName": self.table, "Item": row}}])
        except Exception as error:
            if conditional(error):
                return False
            raise
        return True
