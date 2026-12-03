# Cross-AZ recovery from a selected EBS snapshot

The [technical adapter](recovery_adapter.py) shares the launch, DynamoDB
receipts, attachment checks and [SSM document](sql-recovery-volume.ssm.json)
with [Same-AZ recovery](SAME-AZ.md). It prepares a candidate with only the
management security group in the approved private subnet in another AZ.
The writer AZ, source host and source EBS can be unavailable. Only the
regional snapshot and destination resources are read. The coordinator still
owns fencing, promotion, DNS, ECS and retirement.

## Source binding

Use the existing three operation names and START/POLL envelope. For volume
preparation and SQL recovery, `selectedSource` is
`{"kind":"EBS_SNAPSHOT","sourceRef":"<authorized point>"}`. The trusted
`admit` callback resolves that point throughout the attempt, including
launch, whose input carries only `targetAzId`.

Supply the v2 writer identity, data-volume creation history, source AZ ID
and generation through `WriterOrigin`. `SnapshotSelection` pins the
authorized reference, snapshot ID, exact snapshot start time, volume size,
and writer activation time and optional deactivation cutoff known at
selection. The deployment binding supplies the policy ID, exact KMS key
ARN and authorized maximum age (four hours by default). Keep the projection
stable within the attempt. If new evidence invalidates the generation or
time window, A revokes the next permit and reconciles existing resources.

The [existing snapshot verifier](../storage/ebs_snapshots.py) rereads the
exact ID before create and before first attachment. It verifies completion,
standard storage tier, owner, region, DLM policy and schedule, source
volume and generation, time window, age and encryption. A missing,
stale or changed point blocks attachment. Readback of a volume already
requested continues from its frozen provenance. An attached, verified copy
can be mounted and recovered after routine snapshot expiration.

## Effects and reconciliation

| Operation | Effects and handoff |
| --- | --- |
| `prepare_sql_instance` | Uses the common launch. `SqlProvisioningId` equals the bootstrap `attemptId`. The separate `launchClientToken` is tagged on the primary ENI. After a lost response, read the ENI in the destination subnet, then describe only its instance ID. Insufficient capacity is reported to the coordinator. [DescribeInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html) |
| `prepare_recovery_volume` | Reconcile `create-snapshot-volume` after `SNAPSHOT_VOLUME_VERIFIED`, then issue a new authorized `START` for `attach-snapshot-volume`. Reconcile `SNAPSHOT_ATTACHMENT_VERIFIED`, then issue a separate `START` for `mount-snapshot-volume`. Success is `VOLUME_MOUNTED`. |
| `recover_database` | Bind the destination EBS and TLS handoff to the mount receipt. The common bootstrap receives `EBS_SNAPSHOT`, requires existing XFS and SQL log files, attaches the database, checks the layout and runs CHECKDB. Success is `SQL_DATABASE_VERIFIED`. |

The create request uses one deterministic `ClientToken` to provision an
encrypted gp3 at the snapshot size. It correlates the same token with
`SqlRecoveryVolumeToken` and tags the volume with the candidate launch
token, source volume, AZ ID and generation, snapshot ID, start time and
DLM policy. The isolated disk has neither the DLM selector nor an active
writer generation. The adapter checks that Fast Snapshot Restore is off
for the point in the target AZ and requests standard initialization. It
validates the resulting volume before accepting it. [EBS initialization](https://docs.aws.amazon.com/ebs/latest/userguide/initalize-volume.html)

Each effect uses one coordinator permit and the same DynamoDB write-ahead
receipt. Lost create acknowledgements are reconciled by tag, returned ID
when known, exact create parameters and current state. A creating volume
stays pending. Missing visibility or contradictory identity never grants a
replay. A definitively rejected AWS call yields a failed receipt with its
request ID. An identified volume in state `error` yields a failed receipt
with the volume ID. AWS can validate the KMS key asynchronously, so the
create acknowledgement alone cannot establish that the key is usable.
A decides the next attempt once effects are settled. [CreateVolume](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVolume.html)

## Evidence and qualification

| Receipt fields | What they measure |
| --- | --- |
| `recoveryPoint.snapshotState`, `snapshotStartedAt`, `snapshotCheckedAt`, `snapshotAgeSeconds` | Availability and age when the exact point was verified. Mount and SQL receipts retain the verification from just before attachment. |
| `recoveryPoint.consistency` | `EBS_CRASH_CONSISTENT` describes the DLM capture at storage level. Application data recovery is measured separately. |
| `sqlIntegrity` | `PENDING` at mount. `CHECKDB_PASSED` requires a matched SQL host receipt for attach, file-layout verification and integrity. |
| `volumeProvisioningId`, `volumeTiming` | Volume token, EC2 creation time and timestamps for dispatch, readiness and attachment. |
| `ssmDispatchedAt`, `ssmStartedAt`, `ssmEndedAt`, `volumeInitialization` | Mount and SQL command timing and a best-effort initialization sample at each success. AWS may update progress with delay or omit it. No step waits for 100 percent. The receipt [timeline](TIMELINE.md) keeps the sample and any remaining-time estimate. [Volume status](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VolumeStatusItem.html) |

The coordinator at `c32de6b` already uses distinct root and data EBS
identities and the bootstrap provisioning ID. Its current privileged
gateway handles service restart. Replacement still needs the trusted
`admit` and `grant` integrations and a physical fencing verifier for
promotion. Agree how to represent the reserved launch target before an
instance/root exists and the create target before a data EBS ID exists.
The create permit receives the candidate identity, source volume and
snapshot IDs, and reserved volume token. Settle each technical digest
before granting the next effect. [Shared receipt contract](SAME-AZ.md#coordinator-integration)

The gateway needs regional reads of the selected snapshot, destination
ENI and FSR configuration, launch-time ENI tags and permission to create
and tag an encrypted gp3 from the admitted snapshot. Reuse the technical
key scope in the writer table and the recovery-volume SSM document.
`DescribeVolumeStatus` is optional for timing. Scope EBS KMS permissions
to the chosen key, with `kms:GrantIsForAWSResource` on service-created
grants. The path adds no retained service or prewarmed storage.
[EBS encryption permissions](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption-requirements.html)

Qualify a real crash-consistent snapshot with the source unavailable, the
real IAM and key, the TLS handoff and both EC2 attachment views. Use the
timestamped receipts and a known application write marker to measure
hydration impact, SQL integrity and the recovered point. Demonstrate that
the coordinator blocks promotion while fencing is unavailable.
