"""Enqueue a graceful reboot on the admitted guest boot only."""


def reboot_sql_host(identity, original_boot, deadline):
    if not time.time() < deadline <= time.time() + 90:
        return "blocked", "dispatch-window-closed"
    attempted = False
    try:
        with exclusive_host(identity) as descriptors:
            if (unit(SQL_UNIT) not in {"inactive", "failed"} or
                    not service_job_idle("reboot.target", "shutdown.target")):
                return "blocked", "service-state-unconfirmed"
            if boot_id() != original_boot:
                return "blocked", "boot-changed"
            if time.time() >= deadline:
                return "blocked", "dispatch-window-closed"
            try:
                attempted = True
                queued = subprocess.run(
                    ["/usr/bin/systemctl", "--no-wall", "reboot"], pass_fds=descriptors,
                    capture_output=True, timeout=4, check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return "unknown", "reboot-dispatch-unconfirmed"
            return ("queued", "reboot-enqueued") if queued.returncode == 0 else ("unknown", "reboot-dispatch-unconfirmed")
    except HostBlocked as error:
        return "blocked", str(error)
    except (OSError, ValueError, KeyError, TypeError):
        if attempted:
            return "unknown", "reboot-dispatch-unconfirmed"
        return "blocked", "host-exclusion-unconfirmed"


def guest_reboot():
    request = host_request()
    original_boot = os.getenv("SSM_BootId", "")
    if request is None or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", original_boot):
        return {"schema": "sql-host-reboot.v1", "status": "unknown", "reason": "invalid-binding"}
    identity, deadline = request
    outcome, reason = reboot_sql_host(identity, original_boot, deadline)
    return {"schema": "sql-host-reboot.v1", **identity, "bootId": original_boot, "status": outcome, "reason": reason}
