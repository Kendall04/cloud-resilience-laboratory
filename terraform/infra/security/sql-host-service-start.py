"""Start the admitted SQL service with the existing host exclusion locks."""

from contextlib import contextmanager
import time


@contextmanager
def host_lock(path, owner):
    import fcntl

    if any(part.is_symlink() for part in path.parents):
        raise ValueError("untrusted lock path")
    # Do not create a lookalike lock. Backup and bootstrap own their files.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_nlink != 1):
            raise ValueError("untrusted lock file")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield descriptor
    finally:
        os.close(descriptor)


class HostBlocked(ValueError):
    pass


@contextmanager
def exclusive_host(identity):
    with host_lock(BOOTSTRAP / "operation.lock", 0) as bootstrap_lock:
        root_file(CONFIG)
        config = read_json(CONFIG)
        control = backup_control(config)
        owner = {"SchemaVersion": 1, "Database": config["Database"], "Bucket": config["Bucket"],
                 "Prefix": config["Prefix"], "StagingDirectory": config["StagingDirectory"]}
        with host_lock(control / "job.lock", control.stat().st_uid) as backup_lock:
            if read_json(control / "owner.json") != owner or backup(unit(BACKUP_UNIT), control) != "idle":
                raise HostBlocked("backup-not-idle")
            if storage() != identity:
                raise HostBlocked("storage-unverified")
            yield bootstrap_lock, backup_lock


def start_sql(identity, deadline):
    if not time.time() < deadline <= time.time() + 90:
        return "blocked", "dispatch-window-closed"

    attempted = False
    try:
        with exclusive_host(identity) as descriptors:
            state = unit(SQL_UNIT)
            if not service_job_idle() or state not in {"active", "inactive", "failed"}:
                return "blocked", "service-state-unconfirmed"
            if state == "active":
                return "already-running", "service-already-active"
            if time.time() >= deadline:
                return "blocked", "dispatch-window-closed"

            try:
                attempted = True
                result = subprocess.run(
                    ["/usr/bin/systemctl", "--job-mode=fail", "start", SQL_UNIT],
                    capture_output=True, timeout=22, check=False,
                    pass_fds=descriptors,
                )
            except subprocess.TimeoutExpired:
                # A terminated client can leave a systemd job. Prove local convergence before certifying success.
                result = None
            except (OSError, subprocess.SubprocessError):
                return "unknown", "systemd-result-unconfirmed"
            state = unit(SQL_UNIT)
            if not service_job_idle() or storage() != identity:
                return "unknown", "host-readback-unconfirmed"
            if state == "active" and (result is None or result.returncode == 0):
                return "started", "service-active"
            if result is not None and result.returncode != 0 and state in {"failed", "inactive"}:
                return "start-failed", "service-start-failed"
            return "unknown", "systemd-result-unconfirmed"
    except HostBlocked as error:
        return "blocked", str(error)
    except (OSError, ValueError, KeyError, TypeError):
        if attempted:
            return "unknown", "host-readback-unconfirmed"
        return "blocked", "host-exclusion-unconfirmed"


def host_request():
    fields = {
        "instanceId": (os.getenv("SSM_InstanceId", ""), r"i-[a-f0-9]{17}"),
        "provisioningId": (os.getenv("SSM_ProvisioningId", ""), r"[A-Za-z0-9._-]{1,128}"),
        "dataVolumeId": (os.getenv("SSM_DataVolumeId", ""), r"vol-[a-f0-9]{17}"),
    }
    deadline = os.getenv("SSM_DispatchBefore", "")
    if not re.fullmatch(r"[0-9]{10}", deadline) or any(
        not re.fullmatch(pattern, value) for value, pattern in fields.values()
    ):
        return None
    return {name: value for name, (value, _) in fields.items()}, int(deadline)


def service_start():
    request = host_request()
    if request is None:
        return {"schema": "sql-service-start.v1", "status": "unknown", "reason": "invalid-binding"}
    identity, deadline = request
    outcome, reason = start_sql(identity, deadline)
    return {"schema": "sql-service-start.v1", **identity, "status": outcome, "reason": reason}
