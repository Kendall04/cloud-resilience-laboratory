# SQL writer authority

The DEV Data Terraform root provisions one DynamoDB table in on-demand mode.
The neutral [Terragrunt security root](../terraform/live/security/terragrunt.hcl)
provisions a policy scoped to `GetItem` and `PutItem` on that account, region,
table, and `sql-primary` partition key. CI/CD-only security installation omits the
policy. The service recovery gateway attaches this policy when provisioned.
The security root also grants table lifecycle actions
to the existing DEV operator when its exact ARN is configured as
`dev_operator_arn`. This grant covers infrastructure metadata and tags. Item
access belongs to the runtime policy. Terraform provisions an empty table. DynamoDB
encrypts the registry at rest with its default encryption. The registry contains
EC2 identifiers, operation metadata and evidence digests.

- The [Data output](../terraform/modules/target/dev/data/sql-writer-authority.tf.json)
  supplies the table ARN to `DynamoDbWriterStore`.
- The [Security output](../terraform/infra/security/sql-writer-authority.tf.json)
  supplies the managed policy ARN when the full DEV security root is configured.
- [SqlWriterAuthority](../scripts/sql_recovery/authority.py) is the runtime
  contract. Its [DynamoDB adapter](../scripts/sql_recovery/dynamodb.py) uses
  strongly consistent reads and a conditional write per transition. IAM bounds
  access to the item; the trusted runtime enforces transition conditions.

## Commissioning and retirement

An operator starts `initializeWriter` on the existing coordinator. Conditional
admission checks that ECS is drained, the private writer record is absent, and
the DEV SQL inventory and writer registry are empty. One transaction reserves a
deterministic provisioning identity and generation 1 in `sql-lifecycle` while
checking that `sql-primary` is absent. Repeating the same request reads back the
reservation. The detector continues to treat the environment as uninitialized.

While no writer exists, the reservation is the only authority. The
[first-writer flow](../scripts/sql_recovery/initial.py) drives the Storage & TLS
adapter's `INITIALIZE` chain (`prepare_sql_instance`, `prepare_recovery_volume`
on a blank volume, `provision_sql_tls`, `recover_database`, `apply_sql_schema`)
from that reservation. Each remote effect is first recorded in `sql-lifecycle`
as the single pending intent, conditioned on its revision, and is settled only
from the adapter receipt or an exact readback. A lost acknowledgement never
produces a second dispatch, and a reservation that closes after recording its
intent reports an uncertain permit, never a denial. The issuer signs the
initial certificate only while that reservation holds the exact
`issue-sql-certificate` intent.

When the schema is applied, one transaction advances the reservation and
registers generation 1 in `sql-primary` with lifecycle `commissioning`. The
detector ignores a writer in that state, and repairs cannot acquire it. The same
flow then selects the volume for DLM snapshots, records its retention witness,
activates `recovery_app` with the bound secret version (`MAINTENANCE`), attaches
the service security group, creates `sql.demo.internal` with a single CREATE,
and requires the first verified S3 backup. Only then does the writer leave
`commissioning`. ECS delivery starts the services afterwards through its own
readiness gate.

A typed failure, or a mutation window that closes with nothing pending, marks
the attempt `initialFailed` with the launched host, root and any created data
volume. The selector tag, network groups and record are control-plane changes
that land at once or are refused: two minutes after the window, a readback that
still shows one absent settles its intent as not applied and fails the attempt
the same way, so a refused call never holds the reservation. That attempt is never replaced by another one; `retireWriter` removes
it, including a host that has no data volume yet.

A continuation of an ended execution keeps that execution's token, so its
receipts stay valid. `reopen_promotion` gives such a continuation a new expiry
for the same promotion only when nothing is pending and the window has closed.
A partial candidate abandoned after its deadline, or after a recorded failure,
is recorded in the hold as `sql-replacement-abandoned.v1`; promotion refuses it.
`withdraw_promotion` gives back a promotion that never fenced its source, so
the candidate awaits promotion again. Either candidate is removed alone by
[`discardCandidate`](sql-incident-coordinator.md#discarding-a-candidate), which
keeps the writer, its generation and its data and clears the hold, or with the
writer by retirement.

The explicit `retireWriter` request reserves the registry transactionally and
removes the writer from incident admission. Each destructive effect has a
persistent intent and independent readback. Five minutes after its dispatch, an
effect whose resource still stands exactly as before (its preflight passes)
never applied: the permit lapses and the next `START` sends it again. A receipt under `sql-lifecycle`
records confirmed absence of runtime hosts, persistent volumes, the snapshots
of the lab's DLM policy and the writer record. For a commissioned lab, `sql-primary` has a matching terminal state.
These records have no TTL. Follow the
[native lifecycle](../terraform/docs/native-dev-lifecycle.md#down-including-network-only-bootstrap)
before removing their table or the coordinator.

Retirement is final for that table: a `retired` reservation and writer never
admit `initializeWriter` again, so a sealed lab cannot be reused by mistake.
Commission the next lab on a new table, normally by destroying and applying the
Data layer again. In a lab that keeps its Data layer, an operator may instead
reset the table only after `check_retired.py` passes: export every row to a
private file first, then delete them all. Both leave the retirement receipt in
the export or in the destroyed state history, never in the live table.

## Runtime protocol

1. Pin the observed authority version and the unique execution identity when
   admitting an operation. Acquire with both and the expected writer identity
   and generation on every retry. Successful
   acquisition increments the authority version and creates a time-bounded lease.
   It leaves the writer's generation unchanged. An expired lease with a pending
   effect still blocks acquisition and release.
2. Before sending a mutating request, call `begin_effect` with the next sequence
   for the lease, action, current writer generation, exact EC2/EBS identity, and
   SHA-256 of the approved request metadata. Only a confirmed first return grants
   one dispatch. The gateway obtains and uses that permit in the same invocation;
   it does not hand out a reusable permit as a separate workflow step. Disable blind
   retries for writes whose remote API lacks a verified idempotency contract.
   After a lost registry acknowledgement, observe and reconcile the recorded
   intent. When a remote request ID is known, `record_dispatch` can bind it to
   the pending effect without clearing it. The same recorded owner may bind a
   receipt after its lease expires.
3. `reconcile_effect` requires a trusted verifier to establish a terminal
   outcome for that exact intent and exclude any delayed dispatch that could
   still change it. The verifier receives the token, writer, generation, intent,
   optional remote ID and evidence digest. It is safe to record the terminal
   observation after expiry. The service gateway settles the effect and
   releases the lease in one conditional write. A later owner acquires a
   new authority version.
   A missing command response, timeout, or an unknown result leaves the intent
   pending. The item retains the latest terminal receipt and sequence. The
   [workflow journal](sql-incident-coordinator.md) holds incident history.
4. To change writer, require live authority, an empty pending slot, the current
   generation, a different candidate, and a trusted verifier that confirms
   durable isolation of the source. The fence check binds source, candidate,
   generation, token and evidence digest in the registry's environment. On success
   the registry increments only the writer generation. Recording a promotion
   does not enable SQL or change routing. Keep the candidate isolated until the
   later activation operation is authorized under the same authority.

## Storage and TLS integration

The v2 registry records `instance_id`, `availability_zone`, `provisioning_id`,
`root_volume_id` and `data_volume_id`. The provisioning ID is the immutable
bootstrap `attemptId` and EC2 `SqlProvisioningId` tag. Root and persistent
data EBS IDs must be distinct. Storage and TLS preparation additionally owns snapshot lineage,
encryption, endpoint, proof of candidate isolation and a fresh strict TLS
verification. Its results must be discoverable by the immutable operation
identity and request digest after loss of a response. The durable fence verifier
must check the account and region, the actual source identity and generation,
and the candidate and operation to which the evidence applies. It must establish
that the source cannot resume writes during or after promotion. A digest only
identifies evidence. A DynamoDB lease only excludes other registry holders.

The Standard coordinator admits and journals diagnosis independently of
authority acquisition. The [service recovery gateway](sql-service-recovery.md)
owns the verified service-start and guest-reboot effects. The
[native EC2 observation](sql-instance-recovery.md) leaves authority untouched.
The [replacement gateway](sql-incident-coordinator.md#isolated-replacement)
records the writer activation time, an AWS retention observation acquired
before loss, and a replacement hold scoped to the incident and authority
version. During commissioning, invoke `recordSqlRetention` on the staged
gateway under the authorized deployment identity while the registered
instance and data attachment are visible. The operation reads the exact
EC2 mappings and volume attachments itself. Refresh the observation if
the retention configuration changes.

The hold excludes other operations after the mutation lease expires. The
original execution may reconcile its pending effect by readback. A settled
candidate retains the hold and exposes a promotion continuation. The
coordinator reserves the candidate in the same item before any activation.
Promotion commits the new generation only after verified source fencing and
the candidate DNS change. It keeps the reservation through SQL, ECS, KMS and
backup verification. Finalization stores a promotion receipt and releases the
hold in one conditional write. A lost final response can be reconciled from
that receipt.
Candidate operations use `sql-operation#…` records in the same table. Their
targets can bind a deterministic provisioning identity before AWS allocates
the instance and root volume IDs. The issuer reads the same authority wire
contract and checks the concrete instance, provisioning and data volume IDs
of the pending issuance effect. The retention witness also records the
commissioned source private IP for the exact conditional DNS change.

## Local checks

Run `python -I -B -m unittest discover -s scripts/tests/sql_recovery -v` from the
repository root. The focused suite also runs through the existing offline SQL
recovery CI. The tests cover the transition contract and DynamoDB request shapes
with local doubles, with no AWS access.
