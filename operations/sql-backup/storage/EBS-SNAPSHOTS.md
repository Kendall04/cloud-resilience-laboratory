# DEV SQL EBS snapshots

The security Terraform root creates one [DLM policy](../../../terraform/infra/security/sql-snapshot-policy.tf)
and its [dedicated execution role](../../../terraform/infra/security/sql-snapshot-role.tf).
Keeping them under the same owner lets Terraform provision the policy with the
exact role and avoids passing the role to the recovery coordinator. The
CI/CD-only security installation omits both. The full security root publishes
the policy ID and schedule through the `dev_sql_snapshots` output.

The initial schedule runs every **two hours** from 00:00 UTC and retains each
standard snapshot for **one day (24 hours)**. Set `sql_snapshot_interval_hours`
to change the cadence, `sql_snapshot_retention_days` for whole days of
retention, and `sql_snapshots_enabled` to disable the schedule before teardown.
DLM begins a run within the hour following its scheduled time. A two-hour
cadence is a target for scheduling, and a completed usable point can lag it.
Snapshots capture persisted blocks on the data volume while SQL continues
running. Application consistency and recoverability from an abrupt failure
require a restore trial. The policy uses standard regional snapshots and
inherits the source volume's encryption key. [AWS schedule](https://docs.aws.amazon.com/dlm/latest/APIReference/API_CreateRule.html)
· [AWS retention](https://docs.aws.amazon.com/dlm/latest/APIReference/API_RetainRule.html)

## Coordinator contract

The binding pins the account, region and DLM policy ID from `dev_sql_snapshots`.
The writer registry or its authenticated evidence supplies the **data volume**
ID, writer generation, activation time, deactivation or fencing cutoff when
known, and exact KMS key ARN from EC2 readback. Keep the root ID separate.
The generation window uses UTC timestamps. Never infer writer identity from
snapshot or volume tags.

| Tag | Owner and when applied |
| --- | --- |
| `Project=demo`, `Environment=dev`, `Role=sql-data` | Set on the dedicated data volume by the provisioner. The DLM role requires all three, plus encryption, gp3 and the active selector. Root volumes carry `Role=root-ebs`. |
| `SqlSnapshotTarget=dev-active-sql-data` | The single DLM selector. The coordinator applies it only when the exact volume is attached to the confirmed active writer. Isolated candidates and any volume being moved between hosts lack this tag. DLM treats multiple target tags as OR, so environment and role are IAM checks. |
| `SqlWriterGeneration=<generation>` | The coordinator sets the current positive generation with the selector in the same tagging request. DLM copies it into the snapshot, where it records provenance. |
| `SqlSnapshotPolicy=dev-sql-data` | The DLM schedule adds this marker to the snapshot. DLM supplies its system policy and schedule tags. |

Under the existing writer lease, A reconciles the source and new writer's exact
volume IDs and attachments. Remove the old selector and check readback before
setting the new one, including a Same-AZ reassignment of the same data disk.
Record the generation's cutoff. Once the new writer is confirmed, apply
`active_volume_tags(generation)` to its data volume and verify that the
selector identifies only that volume. Reconcile a lost tagging response by
reading that exact volume and its tags under the recorded intent. Keep a move
or inactive writer out of scheduled selection. A run already in flight can
settle after the tag changes. The selection window below rejects points started
outside the authorized generation. [DLM target semantics](https://docs.aws.amazon.com/ebs/latest/userguide/dlm-elements.html)

The coordinator's tag grants should allow `CreateTags` only on approved DEV
SQL data volumes for the selector and generation keys, and `DeleteTags` only
for the selector. It needs same-region `DescribeSnapshots` for discovery.
The execution role can create only snapshots of matching encrypted DEV gp3
data volumes, tag those at creation and expire DLM-owned marked DEV snapshots.
The provisioning principal needs lifecycle-policy management and
`iam:PassRole` scoped to the dedicated role and the DLM service. Retirement
permissions remain with the authorized retirement actor. [AWS DLM IAM](https://docs.aws.amazon.com/service-authorization/latest/reference/list_dlm.html)

## Discovery and readback

Use [ebs_snapshots.py](ebs_snapshots.py) with the caller's EC2 client in the
binding's region. `discover_recovery_snapshots` returns eligible snapshots
newest first and the rejection reasons for other points on the expected
volume. It verifies owner, policy, schedule, environment, role, volume,
generation, status, encryption and key. The point must start in the writer
window from activation inclusive to cutoff exclusive, and be **at most four
hours old** by default. The coordinator can pass a different authorized age
bound. The [Cross-AZ adapter](../recovery/CROSS-AZ.md) uses
`read_recovery_snapshot` to revalidate the exact ID before create and
attachment. Snapshot discovery proves eligibility from metadata.
The coordinator still decides the source, enforces fencing and owns any later
restore. Missing eligibility is a reason to consider the verified SQL backup
in S3.

`list_policy_snapshots` paginates an inventory with the exact policy and
account. Filter by volume for retirement of a specific source or omit the
volume for lab closure. Consume every page successfully before treating an
inventory as complete. API denial, partial reads and inconsistent results
remain unknown. Unlike recovery discovery, retirement inventory includes
pending, old and superseded-schedule snapshots. A reader cannot mutate AWS.

## Retirement and cost

1. Removing a target tag stops DLM from managing existing points for that target.
   A promotion removes the old writer's selector (`retire-old-dlm`) and
   selects the successor's volume. Nothing is deleted then: the old lineage's
   snapshots, like the old data volume, stay unmanaged as recovery sources
   until a full retirement removes them. There is no separate expiry actor, so
   each promotion keeps at most one retention window of incremental points
   (12 at the 2-hour default) and the old volume until teardown.
2. For full teardown, apply `sql_snapshots_enabled = false` first so no new
   point starts. `retireWriter` then removes each selector with its volume and
   deletes every snapshot of the lab's policy, pending points once completed.
   Points that DLM finished after the plan was recorded are added to the same
   reservation, and the retirement seals only when the policy inventory is
   empty, together with no host, volume or DNS record. The lifecycle role
   deletes only snapshots that carry the policy's tags, the same scope DLM
   expires them in. A denied read or an unavailable status leaves closure
   pending. Remove the policy and role after the retirement receipt. S3
   copies follow their own age-based lifecycle.
3. Changing age-based retention applies to new snapshots. Old points keep
   the preceding retention. Keep the schedule name stable. Disabling or
   deleting DLM and removing the target tag can leave billable snapshots.
   The lab uses the same inventory for those exceptions, without extra
   schedules or archival copies. [AWS lifecycle changes](https://docs.aws.amazon.com/ebs/latest/userguide/modify.html)
   · [AWS target removal and retirement](https://docs.aws.amazon.com/ebs/latest/userguide/snapshot-ami-policy.html)

DLM adds no service charge. EBS bills retained incremental blocks in the
standard tier. Using **USD 0.05 per GB-month** as a reference for us-east-1,
**15 GB-month** of stored blocks is about **USD 0.75/month**. Actual storage
depends on used and changed blocks, retention and any outstanding retirement.
This estimate covers snapshots only. [DLM pricing](https://docs.aws.amazon.com/ebs/latest/userguide/snapshot-lifecycle.html)
· [EBS pricing](https://aws.amazon.com/ebs/pricing/)

The first authorized AWS trial must verify role assumption, snapshot creation
and copied tags, expiry, the retirement inventory and actual recovery. The
current increment supplies declarative scheduling and read-only selection.
