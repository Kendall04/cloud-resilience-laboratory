# Network and database recovery

The lab exercises two recovery mechanisms. NAT egress is restored automatically after an instance replacement and was tested in DEV. The SQL writer is recovered by an autonomous coordinator that repairs the existing writer or promotes an isolated replacement; it was qualified on AWS DEV on 29-30 November 2026 and again on 2-3 December 2026 for later fixes. Each lab was retired after testing. The [results](RESULTS.md#autonomous-sql-recovery-on-aws-dev) summarize both windows; the raw evidence is kept outside the repository.

## Automatic NAT Recovery

Each Availability Zone uses a NAT instance managed by its own Auto Scaling group. EventBridge triggers dedicated Lambda handlers when a replacement instance launches:

1. Associate the zone's Elastic IP (EIP) with the replacement instance.
2. Point the private default route at the replacement network interface.
3. Disable EC2 source/destination checking so the instance can forward traffic.

Instance bootstrap enables IP forwarding and address translation. The handlers verify the replacement and its scope before acting. Event delivery and asynchronous execution have separate failure destinations for investigation. Recovery restores egress within the affected zone. Forwarding evidence comes from a private subnet request that traverses the repaired path.

See the [handler implementation](../scripts/recovery/nat.py), [instance bootstrap](../scripts/nat/user_data.sh), and [operator runbook](../terraform/docs/e13-nat-reliability.md).

## Hourly SQL backups

A persistent systemd timer runs the native backup producer on the SQL EC2 host. The producer creates a copy-only backup with checksums, verifies it with SQL Server, and publishes the backup and manifest to versioned S3 with KMS encryption. The manifest and receipt bind object versions, size, and SHA-256. A recovery uses a verified pair protected from retention expiry.

The producer, storage checks, and recovery have distinct responsibilities. A scheduled backup establishes an hourly objective; EBS snapshots of the active data volume add a second recovery source. Recovery after abrupt loss still depends on the last usable backup. See the [backup runbook](../operations/sql-backup/README.md) and [storage operations](../operations/sql-backup/storage/README.md).

## SQL writer authority

The DEV Data root declares a DynamoDB writer registry, and the Terragrunt
security root declares its runtime policy. A new deployment explicitly registers
the first writer. The registry coordinates operations and records the evidence
required to promote a replacement. See the [authority contract](sql-writer-authority.md)
for initialization, reconciliation, and the integration boundary.

The [SQL incident detector](sql-incident-detection.md) observes the registered
DEV writer and publishes evidence for diagnosis.
The [diagnosis entry point](sql-incident-diagnosis.md) validates the event,
collects fresh evidence, and recommends a strategy or records a blocker.
The [Standard incident coordinator](sql-incident-coordinator.md) deduplicates
deliveries, records the outcome and notifies operators for unresolved
incidents. The [service recovery gateway](sql-service-recovery.md) can start
SQL on a qualified existing writer. The [existing-instance path](sql-instance-recovery.md)
observes AWS automatic recovery and supports an opt-in guarded guest reboot.

## Autonomous SQL replacement

When the writer's instance is lost, the coordinator prepares an isolated
candidate through the [technical adapter](../operations/sql-backup/README.md):

1. Choose the newest admissible point: the original data volume in its zone, a
   verified EBS snapshot, or an exact S3 backup. No point means no attempt.
2. Launch the candidate from the reviewed image, attach or restore the data,
   issue its certificate from the KMS-backed CA, and run `DBCC CHECKDB`.
3. Require positive fencing of the old writer, revalidate the point, activate
   the runtime login, publish `sql.demo.internal` and commit the new generation.
4. Verify every ECS task and an API write that always rolls back, then start the
   backup producer and confirm the first backup before releasing the reservation.

Each effect is a single recorded permit settled by readback, and an uncertain
effect keeps the candidate reserved. An ended execution is continued with the
same token by an explicit operator request. SQL remains a single-writer system
without HA or PITR. The supervised SQL times in the [results](RESULTS.md)
measured the earlier topology and are not evidence for this path.
