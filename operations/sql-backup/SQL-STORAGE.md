# SQL application storage on DEV

The DEV Data root publishes the launch template and size, type, encryption and
mount settings for a separate data EBS volume. The template starts a private
host with an encrypted, replaceable gp3 root. The coordinator owns the runtime
EC2 and data-volume IDs, attachment and retirement. It supplies a management
group for launch and attaches the SQL service group during promotion.
The root also owns the private `demo.internal` zone of that VPC and publishes
it in `sql_endpoint`; the coordinator alone writes the `sql.demo.internal` A
record. For a full lab teardown, settle the writer and reconcile its data
disks with the coordinator before removing the declarative launch recipe, the
zone or the network. Retire the record before the zone.

| Surface | Location |
| --- | --- |
| Application MDF, LDF and supported NDF files | XFS on EBS at `/var/opt/mssql/app-data/database` |
| Ubuntu, host configuration, SQL system databases and logs | EC2 root |
| Backup staging and restore downloads | Private directories below `/var/opt/mssql/backup` on EC2 root |

## Host operations

The [clean SQL AMI and shared bootstrap](image/README.md) preloads the verified
package, including `sql_storage.py`. The host needs Linux Nitro NVMe,
XFS tools, util-linux, Python and the SQL service unit. The coordinator verifies
the exact attached EBS, AZ, encryption key, sole attachment and
`DeleteOnTermination=false`. For a new disk it binds the operation to the
recorded EC2 create result and verifies the absence of a source snapshot.

The shared bootstrap calls `sql_storage.py` preparation with the authorized
binding. The original requires completed fencing.
The recovery modes require an existing XFS filesystem. For `new`, also pass
`--operation-id` and `--create-result`. The latter is the JSON projection
`operationId`, `volumeId`, `snapshotId` (an empty string), `encrypted` (true)
and `volumeType` (`gp3`) from the admitted blank EBS creation. These are
metadata from the coordinator, which verifies their provenance and the live
attachment; the host validates the fields and NVMe identity. An existing
signature blocks the first call. The formatter uses no force flag and
rechecks device identity and signatures immediately before acting. The host
refuses rebinding to a different disk, source or creation operation.

Continue engine and credential setup with the mounted disk. On reboot the
systemd dependency mounts the bound EBS and validates it before SQL starts.
The bare mountpoint is root-owned and inaccessible to SQL. With the strict
local administrative SQL connection in `SQL_RESTORE_CONNECTION_STRING`, run the
backup CLI with its public configuration and one of these actions:

- `initialize-database` creates the application DB with explicit MDF/LDF paths.
  The data directory must be empty. The approved schema and the runtime
  principal follow as [separate operations](recovery/FIRST-WRITER-AND-ACTIVATION.md).
- `attach-database` opens copied or retained files on the data EBS. It requires
  the original primary file and log, and refuses foreign entries.
- `restore` uses exact remote versions and moves every admitted MDF/LDF/NDF
  to the mounted EBS. The configured application DB is the default target.
  The operation refuses existing databases and files.
- `verify-database-layout` checks the SQL catalog and files against the
  mounted volume. The backup producer performs the same check before backup.

An uncertain action requires readback before retry or promotion. The storage
tools do not authorize writers or enable the backup timer. The separate
[EBS snapshot policy and coordinator contract](storage/EBS-SNAPSHOTS.md)
defines when the active data volume is eligible. TLS issuance and live AWS
qualification remain separate. See the [backup protocol](README.md) and the
[earlier AWS trial](../../docs/V2-RECOVERY-SECURITY-20261105.md).
