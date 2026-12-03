"""Read-only scheduled SQL maintenance on the recovery gateway."""

from hashlib import sha256
import os
import re
import time

from .dynamodb import DynamoDbWriterStore
from .monitor import DAY, Monitor, epoch
from .service_gateway import AwsInstancePort


def run_monitor(event, session, config):
    prefix = os.environ["SQL_RECOVERY_EXECUTION_PREFIX"]
    execution = event["executionId"]
    now = time.time()
    scheduled = epoch(event["scheduledAt"])
    if (set(event) != {"operation", "executionId", "scheduledAt"} or
            not execution.startswith(prefix) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", execution[len(prefix):])
            or not -10 <= now - scheduled <= 360):
        raise ValueError("SQL maintenance envelope rejected")
    table = os.environ["SQL_RECOVERY_TABLE_ARN"]
    store = DynamoDbWriterStore(session.client("dynamodb", config=config), table)
    monitor = Monitor(store, session.client("stepfunctions", config=config), prefix, time.time)
    if event["operation"] == "reviewSqlCoordinator":
        return {"status": "reviewed", "notice": monitor.review()}
    if event["operation"] not in {"checkWriterTls", "checkSqlBackups"}:
        raise ValueError("SQL maintenance operation rejected")
    port = AwsInstancePort(session.client("ssm", config=config), None, None, None, None, time.time,
                           os.environ["SQL_RECOVERY_HOST_DOCUMENT"], os.environ["SQL_RECOVERY_HOST_VERSION"])
    if event["operation"] == "checkSqlBackups":
        return run_backup_health(store, monitor, port, scheduled, session, config)

    def observe(writer):
        scope = [writer.instance_id, writer.provisioning_id, str(int(scheduled // DAY))]
        comment = "sql-tls-expiry:" + sha256(":".join(scope).encode()).hexdigest()
        result = port.read_host(writer, comment, certificate=True)
        if result and (certificate := result.get("certificate")):
            if (not isinstance(certificate, dict) or set(certificate) != {"notAfter", "sha256"} or
                    not re.fullmatch(r"[a-f0-9]{64}", certificate["sha256"])):
                return None
        return result

    return monitor.tls(observe, int(os.environ["SQL_TLS_RENEW_DAYS"]), int(os.environ["SQL_TLS_CRITICAL_DAYS"]))


def run_backup_health(store, monitor, port, scheduled, session, config):
    """Backup Health on the reviewed replacement binding: the restore reader, permissions and producer config."""
    import hashlib
    import json

    from sql_backups import BackupStore

    from .backup_health import BackupHealth
    from .replacement_gateway import bind_replacement

    coordinator, settings = bind_replacement(store, session, config)
    config_text = settings["public_backup_config"]

    def backup_store(state):
        locations = [location for location in coordinator.sources.locations()
                     if location.availability_zone == state.writer.availability_zone]
        if len(locations) != 1 or hashlib.sha256(config_text.encode()).hexdigest() != locations[0].config_sha256:
            raise ValueError("BACKUP_STORE_BINDING_UNVERIFIED")
        binding = locations[0]
        return BackupStore.from_config(binding.account_id, binding.region, json.loads(config_text),
                                       binding.backup_retention_days)

    def observe(writer):
        scope = [writer.instance_id, writer.provisioning_id, str(int(scheduled // 1800))]
        return port.read_host(writer, "sql-backup-health:" + sha256(":".join(scope).encode()).hexdigest())

    health = BackupHealth(store, monitor, coordinator.sources.cloud.s3, backup_store, time.time, observe_host=observe,
                          stale_seconds=int(os.environ.get("SQL_BACKUP_STALE_SECONDS", "7200")),
                          pause_allowance_seconds=int(os.environ.get("SQL_BACKUP_PAUSE_ALLOWANCE_SECONDS", "3600")))
    return health.check()
