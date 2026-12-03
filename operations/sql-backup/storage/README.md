# SQL recovery point tools

Read-only helpers that the coordinator and the recovery adapter share:

- `sql_backups.py`: discovers the native backups of one writer lineage in the
  versioned S3 bucket and rereads one exact manifest and backup version pair.
  It checks the current versions, manifest schema and lineage, the writer
  window, age and retention margin, KMS key, length and stored SHA-256 checksum.
  It reads metadata only; the restoring host downloads the bytes and verifies
  SHA-256 and `RESTORE VERIFYONLY`. See [S3 recovery](../recovery/S3-BACKUP.md).
- `ebs_snapshots.py`: discovers and revalidates DLM snapshots of the active data
  volume. See [EBS snapshots](EBS-SNAPSHOTS.md).

Neither helper writes to AWS, selects a source or authorizes an effect. S3
Lifecycle, declared in the security root, expires backup runs; no tagging,
admission or restore-hold step is needed.

Offline tests, without AWS:

```sh
python3 -I -B -m unittest discover -s operations/sql-backup/storage -v
```
