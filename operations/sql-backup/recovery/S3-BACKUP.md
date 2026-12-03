# Recovery from a verified SQL backup in S3

The [technical adapter](recovery_adapter.py) restores one exact native backup
into a new isolated candidate. It shares the launch, DynamoReceipts, attachment
checks, [SSM document](sql-recovery-volume.ssm.json), TLS handoff and
[bootstrap](../image/README.md) with the [Same-AZ](SAME-AZ.md) and
[Cross-AZ](CROSS-AZ.md) paths. It never reads the failed writer, its data EBS or
its SSM agent, and it needs no final backup. The coordinator chooses the source
and still owns fencing, promotion, DNS, ECS and retirement.

## Backups and retention

The hourly producer takes a `COPY_ONLY` full backup with checksums, runs
`RESTORE HEADERONLY` and `VERIFYONLY`, and publishes the `.bak` before its
manifest. Both objects are written once (`If-None-Match: *`) with the dedicated
backup CMK. Manifest schema 2 binds the backup version, byte length, SHA-256 and
the writer lineage that produced it: generation, instance, provisioning ID, data
EBS and activation time. A host without that lineage records the failed attempt
`WRITER_LINEAGE_REQUIRED` and publishes nothing.

The [security root](../../../terraform/infra/security/sql-backup-storage.tf)
owns the versioned, KMS-encrypted bucket, its policy and the S3 Lifecycle.
Current run objects expire after **seven days** and noncurrent versions one day
later. Expired delete markers and incomplete multipart uploads are cleaned up.
S3 server access logs for this bucket go under `sql-backups/` in a separate
private, versioned bucket. It uses SSE-S3 because log delivery does not accept
a KMS default key, and it does not log itself. Its policy lets only S3 log
delivery write, and only for the backup bucket in this account. Log objects
expire after `sql_backup_access_log_retention_days` (seven by default) and
noncurrent versions one day later. The tfsec findings for its missing
self-logging (AVD-AWS-0089) and its SSE-S3 key (AVD-AWS-0132) are the only
owner-reviewed exceptions in the [static findings
baseline](../../../.github/scripts/ci/static-findings.json); both rules still
apply to every other bucket.
Automatic admission accepts points up to **four hours** old, which leaves more
than 24 hours of retention margin. Lifecycle replaces the earlier tagging,
admission and restore-hold tools. The producer's own `check` threshold remains
a Backup Health input.

## Source binding

Use the existing operations and START/POLL envelope with
`selectedSource={"kind":"S3_BACKUP","sourceRef":"<authorized point>"}`.
The trusted `admit` callback supplies `BackupSelection`: the exact manifest key
and version, backup version, SHA-256, bytes and start time, and the producing
writer's generation, instance, provisioning ID, data EBS and activation window.
The binding adds the data volume size (20 GiB), the automatic age bound and the
retention days. The public producer configuration, bound by its hash, supplies
the bucket, prefix and keys.

A point from the current generation must name the active writer recorded by A.
An earlier generation, or an age bound other than the binding default, requires
`decisionRef` with A's explicit decision. The candidate can use the writer's AZ
or another admitted AZ.

[sql_backups.py](../storage/sql_backups.py) supplies the read-only selection.
`discover_recovery_backups` lists eligible points for one lineage, newest first,
with rejection reasons for the rest. `read_recovery_backup` rereads one exact
pair: both objects must be the current single versions without delete markers.
Every read already names its version ID. Currency is a retention requirement:
Lifecycle counts the retention window from the current version, a noncurrent
version expires one day later, and a second version or a delete marker means
the run was rewritten or has started to expire. The reader checks the manifest
schema and lineage, the writer window, age and retention margin, KMS key,
length and the stored full-object SHA-256 checksum. This
admission reads metadata only. The adapter revalidates the point before
creating the volume, before attaching it and before dispatching the restore.
A missing, superseded or changed point blocks the step. The adapter never
substitutes a newer point or another backup.

## Effects and reconciliation

| Operation | Effects and handoff |
| --- | --- |
| `prepare_sql_instance` | Common isolated launch. |
| `prepare_recovery_volume` | `create-backup-volume` makes a blank encrypted gp3 with one deterministic `ClientToken`, tagged with the token, candidate, source lineage and run. After `BACKUP_VOLUME_VERIFIED`, A issues a new `START` for `attach-backup-volume`. After `BACKUP_ATTACHMENT_VERIFIED`, A issues a separate `START` for `mount-backup-volume`: the host checks the blank create result and NVMe identity, formats XFS without force and mounts it. Success is `VOLUME_MOUNTED`. |
| `provision_sql_tls` | Common TLS operation, bound to the mounted volume. |
| `recover_database` | The host initializes SQL with TLS, downloads the exact versions to root staging, and checks length, SHA-256 and `VERIFYONLY`. It runs `RESTORE ... WITH MOVE` to the data EBS, without `WITH REPLACE`, then layout checks and `CHECKDB`, and provisions the health probe login. Success is `SQL_DATABASE_VERIFIED`. |

The host receives the same S3 source in both host commands: the blank create
result and the exact manifest key and version. The storage helper formats only
that blank volume.

Lost create, attach and SSM acknowledgements use the shared reconciliation.
The volume is found by its token tag; the command by its document, comment and
parameters. A restore that started without a host success receipt stays
`UNKNOWN` and is never sent again; its candidate stays isolated. The host stops
before SQL `RESTORE` for a rejected manifest, content or checksum, an S3 or KMS
read failure, an access or read failure while SQL verifies the staged copy,
failed `VERIFYONLY`, insufficient space or an existing target.
It then returns one of these settled `FAILED` codes: `BACKUP_MANIFEST_REJECTED`,
`BACKUP_CONTENT_REJECTED`, `BACKUP_READ_FAILED`, `BACKUP_VERIFYONLY_FAILED`,
`RESTORE_SPACE_INSUFFICIENT` and `RESTORE_TARGET_NOT_EMPTY`. Any other failure
remains `UNKNOWN`.

SQL ends `RESTORE HEADERONLY` and `VERIFYONLY` with the generic error 3013, so
the error reported with it decides the code. `BACKUP_VERIFYONLY_FAILED` means
a header with unexpected or NULL values, or an error about the backup media
itself (3182, 3183, 3186 to 3189, 3241 to 3243, 3254, 3256, 3266 or 3287). A
permission, open or read error (262, 3201, 3203, 3634 or 15247) returns
`BACKUP_READ_FAILED`, which does not condemn the point, and takes precedence
over a media error because a failed read proves nothing about the content. Any
other cause, a client timeout or a broken connection stays `UNKNOWN`.

After `database.json` records `VERIFIED`, the host removes the staged
`download.bak` and its private run directory. A started, unknown or rejected
restore keeps its copy. Unexpected staging content blocks the cleanup with
`RESTORE_STAGING_UNEXPECTED` and nothing is removed.

| Receipt fields | Meaning |
| --- | --- |
| `recoveryPoint.manifestVersion`, `backupVersion`, `sha256`, `bytes` | The exact point verified immediately before the effect. |
| `recoveryPoint.backupStartedAt`, `backupAgeSeconds`, `sourceGeneration`, `decisionRef` | Point time, age when checked, lineage and any explicit decision. |
| `recoveryPoint.consistency` | `SQL_COPY_ONLY_FULL_BACKUP`. |
| `contentVerification`, `sqlIntegrity` | `HOST_SHA256_AND_VERIFYONLY` and `CHECKDB_PASSED` after restore; `REJECTED` and `NOT_RESTORED` for a typed failure. |
| `volumeProvisioningId`, `volumeTiming`, `ssmDispatchedAt`, `ssmStartedAt`, `ssmEndedAt` | Volume token and timings for creation, attachment and host commands. SqlBackup stage durations are in the receipt [timeline](TIMELINE.md). |

## Producer start

`start_sql_backups` runs in mode `MAINTENANCE` on the active writer after A
commits its generation (`activeGeneration == candidateGeneration`). Its input
is the writer's `instanceId` and data `volumeId`. `BackupProducer` carries A's
promotion evidence and the activation time. The host requires the verified
database and storage receipts of its own bootstrap. It creates the backup and
verification logins, remapping the restored database user, and writes their
private connection files. It writes the lineage to
`/etc/terragrunt-demo/sql-backup/writer.json`, enables `sql-backup.timer` and
runs the first backup.

The result keeps three facts apart. The producer can be `ENABLED`, the host can
report the first run as `REMOTE_VERIFIED` or `FAILED`, and the adapter confirms
the recoverable point in S3 with the same exact-version reader. Only
`FIRST_BACKUP_VERIFIED` reports a confirmed point. `FIRST_BACKUP_FAILED` leaves
the timer enabled. A host claim that S3 does not confirm stays `UNKNOWN`.

## Coordinator and Backup Health dependencies

- `admit` resolves `BackupSelection` from A's records, including the producing
  generation's writer identity and window, and `decisionRef` for earlier
  generations or other age bounds. For `start_sql_backups` it supplies
  `BackupProducer` after promotion is committed.
- `grant` receives a create target with the candidate, the source lineage
  volume and generation, the manifest key and version and the reserved volume
  token. A must represent this target before the volume ID exists.
- The gateway needs `s3:ListBucketVersions` on the runs prefix,
  `s3:GetObjectVersion` on the run objects (`HeadObject` included) and
  `kms:Decrypt` through S3 for the backup key. It also needs the blank-volume
  `CreateVolume` and tag permissions with the data EBS key. Create the gateway
  S3 client with the existing one-attempt configuration.
- The [producer role policy](../../../terraform/infra/security/sql-backup-storage.tf)
  replaces the earlier out-of-band bucket statements.
- [Backup Health](../../../docs/sql-incident-coordinator.md#backup-health)
  reads the producer's `last-attempt.json` through the host observation and
  the manifests through this reader. New attempt codes are `WRITER_LINEAGE_REQUIRED`,
  `S3_OBJECT_READ_FAILED`, `NATIVE_VERIFYONLY_FAILED` for a backup media error
  and `NATIVE_VERIFY_ACCESS_FAILED` for a permission, open or read error during
  verification. Manifests now use schema 2.

## Qualification

The offline suites simulate exact-version absence, delete markers, superseded
versions, lineage and window mismatch, KMS denial, lost EC2 and SSM
acknowledgements, interrupted restore, typed host rejection and a producer claim
that S3 does not confirm.

A local qualification on 2026-11-28 UTC used isolated SQL Express 16.0.4305.5
with S3 simulated. The bootstrap-provisioned backup and verification logins
produced a point, and that point restored `WITH MOVE` onto an empty data
directory with MDF, LDF and NDF files, `CHECKDB` and the known rows. The
restored backup user stayed orphaned until the bootstrap SQL remapped it, and
the remapped login then produced the next point. A repeated restore, a database
left `RESTORING` and a leftover data file were refused before `RESTORE`. The
Python reader admitted the C# schema 2 manifests only for their own lineage. A
4 KiB in-place corruption passed `VERIFYONLY`, so the manifest SHA-256 remains
the content check before restore. A second run the same day checked the 3013
classification against real SQL errors. A missing file and a file the SQL
service could not read (3201) and a verifier without `CREATE DATABASE` (262)
returned the access code, a zeroed file (3241) the media rejection, and a
truncated file the header rejection.

The first AWS qualification must restore a real hourly backup into a blank
volume in each AZ with the real roles and keys, and check Lifecycle expiration
and delete markers. It must confirm that server access logs arrive for backup
writes and reads, with no other bucket able to deliver. It must also run the first
backup after promotion and record download, restore, `CHECKDB` and TLS times.
