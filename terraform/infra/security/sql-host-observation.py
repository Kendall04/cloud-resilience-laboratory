"""Render bounded read-only observations for the SQL host SSM document."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re
import stat
import subprocess

CONFIG = Path("/etc/terragrunt-demo/sql-backup/config.json")
BACKUPS = Path("/var/opt/mssql/backup")
BOOTSTRAP = Path("/var/lib/terragrunt-demo/sql-bootstrap")
STORAGE_HELPER = Path("/opt/terragrunt-demo/sql-backup/sql_storage.py")
DATA_MOUNT = "/var/opt/mssql/app-data"
SQL_UNIT = "mssql-server.service"
BACKUP_UNIT = "sql-backup.service"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
TLS_ROOT = Path("/etc/terragrunt-demo/sql-tls")


def unit(name):
    try:
        check = subprocess.run(
            ["/usr/bin/systemctl", "show", "--property=LoadState", "--property=ActiveState", name],
            capture_output=True, text=True, timeout=2, check=True,
        )
        state = dict(line.split("=", 1) for line in check.stdout.splitlines())
        return state.get("ActiveState") if state.get("LoadState") == "loaded" else None
    except (subprocess.SubprocessError, OSError, ValueError):
        return None


def read_json(path):
    if any(part.is_symlink() for part in path.parents):
        raise ValueError("untrusted metadata path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("metadata must be a regular file")
        body = stream.read(65537)
        if len(body) > 65536:
            raise ValueError("metadata too large")
        return json.loads(body)


def backup_control(config):
    staging = Path(config["StagingDirectory"])
    control = staging / ".service"
    if (not staging.is_relative_to(BACKUPS) or ".." in staging.parts or not control.is_dir() or
            any(part.is_symlink() for part in (control, *control.parents))):
        raise ValueError("untrusted backup control path")
    return control


def backup(active, control=None):
    if active in {"active", "activating", "deactivating", "reloading", "refreshing"}:
        return "running"
    if active not in {"inactive", "failed"}:
        return "unknown"

    try:
        if control is None:
            control = backup_control(read_json(CONFIG))
        try:
            (control / "inhibited.json").lstat()
            return "inhibited"
        except FileNotFoundError:
            pass
        try:
            job = read_json(control / "last-job.json")
            previous = job["Status"]
            # A coordinated resume records the outcome it found; that outcome is the evidence.
            if previous == "OPERATOR_RESUMED":
                previous = job["PreviousOutcome"]
        except FileNotFoundError:
            previous = None
        if previous in {"STARTED", "UNKNOWN", "FAILED_OR_UNCONFIRMED"}:
            return "uncertain"
        if previous not in {None, "REMOTE_VERIFIED_CLEANUP_VERIFIED"}:
            return "unknown"
        return "idle" if active == "inactive" else "unknown"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "unknown"


def backup_attempt(config=None):
    """The producer's own last attempt: identity, stage, failure code and time, never a secret."""
    try:
        if config is None:
            config = read_json(CONFIG)
        staging = Path(config["StagingDirectory"])
        if not staging.is_relative_to(BACKUPS) or ".." in staging.parts:
            return "unknown"
        try:
            attempt = read_json(staging / "last-attempt.json")
        except FileNotFoundError:
            return None
        stage, code, identity, at = attempt.get("Stage"), attempt.get("Code"), attempt.get("Id"), attempt.get("Utc")
        if (stage not in {"STARTED", "LOCAL_VERIFIED", "REMOTE_VERIFIED", "FAILED"} or
                not re.fullmatch(r"[0-9a-f]{32}", str(identity)) or not isinstance(at, str) or len(at) > 40 or
                (code is not None and not re.fullmatch(r"[A-Z0-9_]{1,64}", str(code)))):
            return "unknown"
        return {"id": identity, "stage": stage, "code": code, "utc": at}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "unknown"


def observe(include_certificate=False):
    service = unit(SQL_UNIT)
    sql = "running" if service == "active" else "stopped" if service in {"inactive", "failed"} else "unknown"
    result = {
        "schema": "sql-host-observation.v2",
        "sqlService": sql,
        "backup": backup(unit(BACKUP_UNIT)),
        "backupAttempt": backup_attempt(),
        "serviceJobIdle": service_job_idle(),
        "storage": storage(),
        "bootId": boot_id(),
    }
    if include_certificate:
        result["certificate"] = certificate_expiry() if result["storage"] else None
    return result


def certificate_expiry():
    """Read only the active public leaf published by Storage & TLS."""
    try:
        current = TLS_ROOT / "current"
        if not current.is_symlink() or current.lstat().st_uid != 0:
            return None
        relative = os.readlink(current)
        if not re.fullmatch(r"pairs/[a-f0-9]{64}", relative):
            return None
        leaf = TLS_ROOT / relative / "server.crt"
        root_file(leaf)
        if not 0 < leaf.stat().st_size <= 8192:
            return None
        response = subprocess.run(
            ["/usr/bin/openssl", "x509", "-in", str(leaf), "-noout", "-enddate", "-sha256", "-fingerprint"],
            capture_output=True, text=True, timeout=2, check=True, env={"LC_ALL": "C"},
        )
        expiry, fingerprint = response.stdout.splitlines()
        expiry = datetime.strptime(expiry.removeprefix("notAfter="), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
        value = fingerprint.partition("=")[2].replace(":", "").lower()
        if not re.fullmatch("[0-9a-f]{64}", value) or os.readlink(current) != relative:
            return None
        return {"notAfter": expiry.isoformat(), "sha256": value}
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def boot_id():
    try:
        value = BOOT_ID.read_text().strip()
        return value if re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value) else None
    except (OSError, ValueError):
        return None


def root_file(path):
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("untrusted host file")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("untrusted host file")
    for parent in path.parents:
        info = parent.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("untrusted host directory")


def service_job_idle(*targets):
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager", "--plain", SQL_UNIT, *targets],
            capture_output=True, text=True, timeout=2, check=True,
        )
        return not result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False


def storage():
    """Consume the bootstrap journal and the installed Storage & TLS verifier."""
    try:
        for path in (BOOTSTRAP / "binding.json", BOOTSTRAP / "database.json", STORAGE_HELPER):
            root_file(path)
        binding = read_json(BOOTSTRAP / "binding.json")
        if binding["schemaVersion"] != 1 or read_json(BOOTSTRAP / "database.json") != {"status": "VERIFIED"}:
            return None
        result = subprocess.run(
            ["/usr/bin/python3", "-I", "-B", str(STORAGE_HELPER), "verify"],
            capture_output=True, text=True, timeout=3, check=True,
        )
        attestation = json.loads(result.stdout) if len(result.stdout) <= 512 else None
        if attestation != {"status": "VOLUME_MOUNTED", "volumeId": binding["volumeId"], "mountPath": DATA_MOUNT}:
            return None
        return {"instanceId": binding["instanceId"], "provisioningId": binding["attemptId"],
                "dataVolumeId": binding["volumeId"]}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return None
