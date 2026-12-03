# SQL backup operations

Use the [clean SQL image and shared bootstrap](image/README.md) and the
[application storage contract](SQL-STORAGE.md) for new DEV hosts. The
recovery adapter prepares an isolated candidate with the
[original data EBS](recovery/SAME-AZ.md), a
[volume from a selected EBS snapshot](recovery/CROSS-AZ.md) or a
[restore of an exact S3 backup](recovery/S3-BACKUP.md). The same adapter
builds the [first writer from a blank volume and activates the runtime login](recovery/FIRST-WRITER-AND-ACTIVATION.md).
Each receipt keeps a [technical timeline](recovery/TIMELINE.md) of its effects.
The [SQL incident coordinator](../../docs/sql-incident-coordinator.md) decides
when to use them.

The [recovery guide](../../docs/recovery.md) explains backup and restore design. Use this runbook for integrity, producer troubleshooting, and recovery qualification.

## Producer and integrity

The SQL host uses `sql-backup.timer` and the native `host.py` producer. The [.NET backup CLI](SqlBackup) creates copy-only backups with checksums, runs SQL verification, and publishes backup and manifest pairs to versioned S3 with KMS encryption. Success binds both object versions, byte length, SHA-256 and the writer lineage (manifest schema 2). The adapter's `start_sql_backups` operation writes that lineage on the confirmed writer, provisions the backup logins, enables the timer and confirms the first point in S3. A host without lineage publishes nothing.

`host.py run --config <config> --executable <absolute-binary>` holds a private lock across backup and cleanup. Cleanup requires `REMOTE_VERIFIED`. Systemd supplies separate backup and verification connections. Only the backup child receives those values. AWS access uses the EC2 instance role and checks the account and identity. The timer requires SQL to be running. Its persistence permits one catch-up activation.

## Diagnose an interrupted or failed run

Inspect the timer and service, the private last-job receipt, and bounded logs. Check SQL availability, staging space, role and KMS access, and the last verified backup pair. An API that continues serving can still have a failed backup.

`host.py inhibit --config <config> --wait-seconds 600` prevents new wrapper runs and waits without killing the current job. A timeout leaves inhibition in place. `status` reports wrapper state. `resume` is explicit. An interrupted `STARTED` or `UNKNOWN` operation requires reconciliation because local idleness does not establish that SQL or remote writes stopped.

## Retention and package integrity

Local cleanup retains two verified backups by default. It rechecks the exact remote versions, manifest, KMS identity, and hashes before removing an older locally owned copy. Failed or foreign directories require review.

The [security root](../../terraform/infra/security/sql-backup-storage.tf) owns the bucket, its backup CMK and the S3 Lifecycle: run objects expire after seven days and noncurrent versions one day later, with expired delete markers and incomplete uploads removed. Server access logs for the bucket go to a separate private SSE-S3 bucket and are kept seven days by default. Recovery admits points up to four hours old by default. See [recovery point tools](storage/README.md). Preserve the required KMS keys, secret versions, and trust material with the backups.

The [package builder and installer](package.py) validate source identity, file hashes, modes, and archive safety. The installer previews by default. A real install needs the reviewed package hash, approved public configuration, and explicit confirmation. It does not enable the timer. Use `local_release.py` and `verify-bundle` to bind the actual payload to its reviewed source.

## TLS and recovery qualification

The [DEV KMS issuer and TLS operations](tls/README.md) document initial
publication, candidate issuance and active-writer renewal. Every host,
first writer or candidate, installs an instance certificate from the
[KMS-backed issuer and image bootstrap](tls/README.md#coordinator-handoff)
against the pinned public CA before SQL setup.

The earlier supervised cold recovery and its scripts were retired; its November
AWS evidence stays in [V2 recovery security](../../docs/V2-RECOVERY-SECURITY-20261105.md)
as a record of the previous topology. The autonomous path was qualified on AWS
DEV on 29-30 November and 2-3 December 2026, including positive source
fencing, recovered-data verification and the first verified backup before a
new writer is released.

[Results](../../docs/RESULTS.md) record both observed restore durations. [Offline checks](../../terraform/docs/validation.md) cover the code contracts. Backup execution, retention admission, restore holds, and live restoration each have separate operational effects.
