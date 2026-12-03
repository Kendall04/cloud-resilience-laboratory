# SQL service recovery

The Standard coordinator can start `mssql-server.service` on the registered
DEV writer. A recent `startSqlOnExistingInstance` recommendation opens this
path. The [diagnosis](sql-incident-diagnosis.md) verifies the bound host,
stopped unit, clear maintenance, idle backup, and authorized data mount.

## Admission and dispatch

1. The gateway binds the original event, diagnosis and execution ARN to the
   incident ID. It compares the entire writer identity and generation, then
   conditionally acquires the diagnosed authority version for 180 seconds.
2. Under the new authority version, the existing Lambda rereads the
   registry and obtains fresh EC2, EBS, maintenance and SQL results. It
   verifies the root and data mappings and the encrypted, exclusive data
   attachment. If a physical SQL query already verifies the application
   database, the gateway releases the lease and reports `alreadyHealthy`.
3. The gateway records the exact `start-sql` intent and sends Run Command
   only after that write is acknowledged. The SSM comment carries the
   request digest. The absolute dispatch deadline is the earlier of the
   event deadline and 90 seconds after assessment. The request has one
   target, a pinned document version, a 30-second delivery deadline, and a
   45-second plugin limit.
4. On the host, the document holds the existing bootstrap
   `operation.lock` and backup `.service/job.lock` during the final checks
   and the start. It checks the backup owner, inhibit marker, last outcome,
   and systemd state. It compares the verified mount with the bootstrap
   binding and the admitted instance, provisioning ID and data EBS.
   A running unit produces an `already-running` receipt. A stopped unit and
   idle systemd job queue permit one `systemctl --job-mode=fail start`.

Cooperating restore and maintenance operations use the writer authority or
the corresponding host exclusion lock. Complete their reconciliation
before enabling automatic service recovery again.

## Reconciliation and closure

The workflow waits 15 seconds between at most six readbacks. It never
resends `SendCommand` after a lost response. The gateway looks up the
command by the stored ID or by exact document, instance and digest comment.
It verifies the terminal SSM plugin receipt, document version, timestamps
and host identity. The existing Lambda independently verifies the acquired
authority, current EC2/EBS and a new physical SQL connection. The probe
uses strict certificate and hostname checks and confirms that online data
and log files belong to the application directory on the bound mount. It
returns a single result code without file paths.
[SQL Server catalog permissions](https://learn.microsoft.com/en-us/sql/relational-databases/system-catalog-views/sys-database-files-transact-sql?view=sql-server-ver17)

`recovered` requires both a confirmed start receipt and successful independent
verification. A known local refusal or confirmed failed start escalates; its
reconciled effect does not confer permission for a replacement. Missing or
uncertain SSM evidence and failed post-start verification leave the intent
pending and block new mutators even after lease expiry. The journal records
`recoveryIncomplete` and alerts the operator if the workflow exhausts its
readback budget.

For an incomplete operation, recover the original event, diagnosis and
execution ARN from the Standard execution history. An authorized operator
can invoke the gateway's `reconcileSqlService` operation with the original
input and the same pinned document to process newly available evidence.
Use the writer record and command ID or digest comment to investigate.
An empty SSM search, a job timeout or a successful SQL probe on its own
does not certify the end of a pending dispatch.

## Commissioning and teardown

Provision the [service recovery resources](../terraform/infra/security/sql-service-recovery.tf)
through the Security Terragrunt root. Build the reviewed Lambda ZIP locally
and supply its absolute path and printed base64 SHA-256 as
`sql_service_recovery_binding.package_path` and `.package_sha256`.

```sh
python -I -B scripts/sql_recovery/package.py /absolute/path/sql-service-recovery.zip
```

The binding defaults to disabled. Before enabling it, qualify all of the
following on the approved Storage & TLS host:

- Register the instance, AZ, separate root and data EBS IDs and the
  immutable bootstrap `attemptId`. The launcher sets the same ID in its
  `SqlProvisioningId` EC2 tag. Keep the launch template's DEV SQL tags.
- Verify the installed root-owned bootstrap journal and
  `sql_storage.py verify` receipt for the XFS data mount. Qualify that
  the real SSM agent supports parameter environment-variable interpolation.
- Check that the native backup owner metadata and existing `job.lock` are
  present and usable after commissioning. A fresh host with no lock, a
  missing mount or an unfinished bootstrap cannot start automatically.
- Qualify the shared PKI and probe login against `demodb` with certificate
  identity `sql.demo.internal`. The current probe requires
  `Encrypt=Mandatory`, `TrustServerCertificate=False` and
  `HostNameInCertificate=sql.demo.internal`. The Storage & TLS host enforces
  TLS 1.2. Qualify the shared CA and leaf with the probe and runtime roles
  before using the explicit enable switch.

Disable service ingress and drain or reconcile pending effects before
changing the gateway or document version. Retain their binding until the
writer record and incident journal are settled.

## Local checks

```sh
python -I -B -m unittest discover -s scripts/tests/sql_recovery -v
python -I -B -m unittest discover -s operations/sql-recovery -p 'test_*.py'
dotnet test operations/sql-recovery/SqlIncidentDetector.Tests --no-restore
```

The suites use local doubles. Qualification of AWS Run Command, systemd,
the integrated AMI and TLS remains separate from these checks.
