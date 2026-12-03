# Same-AZ recovery with the original SQL data volume

The technical adapter prepares an isolated DEV host from the existing launch
template, attaches the authorized data EBS, and opens `demodb` from its
existing files. The host uses the same [AMI and bootstrap](../image/README.md)
as the other recovery paths. The adapter needs EC2, SSM and its technical
receipt items. SQL attach uses the existing XFS mount and MDF/LDF checks.
This path opens the original files directly on EBS.

## Operations

[RecoveryAdapter](recovery_adapter.py) accepts the existing schema version 1 `START` and
`POLL` envelopes for mode `RECOVER`, environment `dev`. The source is
`ORIGINAL_VOLUME`. `START` carries the approved operation, incident,
attempt, lease epoch, active/candidate generations, binding and authorization
references, deadline and operation input. `POLL` supplies only the envelope
identity through `leaseEpoch`. Reconcile with the same operation ID and input.

| Operation | Exact `input` | Technical evidence |
| --- | --- | --- |
| `prepare_sql_instance` | `targetAzId` | One private candidate in the bound subnet, exact launch template and AMI, isolated management group, separate encrypted replaceable root, IMDSv2 and SSM Online. |
| `prepare_recovery_volume` | `targetAzId`, `instanceId`, `selectedSource` | Retention before termination, positive source termination, authorized EBS provenance and sole attachment, `DeleteOnTermination=false` from both mappings, and the guest's verified NVMe/XFS mount. |
| `recover_database` | `instanceId`, `volumeId`, `selectedSource` | Current attachment and isolation, admitted TLS handoff, strict SQL readiness and successful attach, catalog/layout verification and CHECKDB. |

`selectedSource` is `{"kind":"ORIGINAL_VOLUME","sourceRef":"<authorized reference>"}`.
The selected EBS must match the coordinator's original-volume ID, generation,
creation timestamp, optional source snapshot, and the exact approved KMS key.
It must be an encrypted gp3 in the source AZ, with the data role and generation
tags. The DLM selector must already be removed for the move. The database
attacher requires the original LDF. The storage bootstrap treats the disk as
recovered and requires existing XFS. On the fresh root, the service group and
runtime login have yet to be enabled. A host receipt stops at technical SQL
recovery. The coordinator still owns candidate qualification and promotion.

## Dispatch and reconciliation

- The launch uses one deterministic EC2 `ClientToken` and a pinned subnet,
  launch template ID and numeric version. The instance tag
  `SqlProvisioningId` equals the bootstrap `attemptId`. The separate launch
  token identifies the call and its primary ENI. EC2
  `LaunchTime` is reported as an observation. [EC2 idempotency](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html)
- Each `START` can dispatch a single write. The technical receipt CAS records
  the exact request digest, effect parameters and correlation before the
  callback acquires the coordinator's **single-dispatch** permit. The SDK
  has one attempt per request. A duplicate invocation observes the effect.
  A `POLL` performs AWS readbacks and receipt updates.
- Attach and mount are two effects in the same operation. After attachment is
  proven, `POLL` returns `IN_PROGRESS / ORIGINAL_ATTACHMENT_VERIFIED` with
  `result.effectSha256`, `result.evidenceSha256` and
  `result.nextEffect=mount-original-volume`. The response is repeatable.
  The coordinator settles the attachment effect under its current lease.
  It then issues the same `START` to request the new mount effect.
- Recovery uses the [closed SSM document](sql-recovery-volume.ssm.json) with
  a numeric version and the SHA-256 returned by SSM for that version. It
  accepts only an original or snapshot volume before calling the baked bootstrap.
  SSM Agent 3.3.2746.0 or later is required for environment-variable
  interpolation. The host checks the baked package hash and consumes the
  existing TLS installation contract. [SSM interpolation](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-troubleshooting.html)
- When AWS loses a response, observations use the EC2 token, both attachment
  views or an exact correlated SSM command. SSM discovery uses the document,
  time window, comment, version, target and parameters, then checks the
  invocation and its small structured host receipt. A missing or ambiguous
  result leaves the effect pending. After the deadline, a pending effect
  stays `UNKNOWN`. A later positive readback can settle it. If a command
  timed out with incomplete evidence, the host can stay isolated for the
  coordinator's verifier to inspect its existing bootstrap journal.
  [SSM eventual consistency](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetCommandInvocation.html)

## Coordinator integration

The coordinator branch at `c32de6b`
has an on-demand DynamoDB table with string partition key `writer_key`.
The writer authority uses `sql-primary` and its incident workflow uses
`sql-incident#<incidentId>`. `DynamoReceipts` uses the same table ARN and
strong reads plus conditional writes under
`sql-operation#<sha256(environment, incidentId, attemptId, operation)>`.
There is one slot per operation per attempt. It binds the operation ID for
the life of the receipt and returns its partition key as `evidenceRef`.
Receipt fields contain public deployment metadata and evidence only. Their
`timeline` adds technical times; see the [technical timeline](TIMELINE.md).

The library is wired inside the trusted gateway. Package `recovery_adapter.py`,
`recovery_aws.py`, `tls_steps.py`, `backup_steps.py`, `ebs_snapshots.py`,
`sql_backups.py` and `package.py` on its Python import path. Create `AwsRecovery.from_session(session, region)` and
`DynamoReceipts(dynamodb_client, table_arn)` from approved deployment
configuration. Supply the following callbacks to `RecoveryAdapter`.

| Callback | Responsibility |
| --- | --- |
| `admit(request) -> Admission or None` | Resolve and validate the exact authorization, current coordinator execution and lease, generations, immutable deployment binding, original data volume and authenticated fence/TLS receipts. Return a stable projection for the same `START`. `POLL` uses the saved projection solely for readback. Restrict who can invoke the gateway. |
| `grant(request, admission, action, target, effect_sha256) -> bool` | Acquire the coordinator's final dispatch permit for this exact effect, in the invocation that will use it. Map `leaseEpoch` to `AuthorityToken.version` and keep the coordinator's sequencing and CAS. Return `False` only when no permit was issued. For a lost or ambiguous permit acknowledgement, raise and leave the technical intent pending. The request deadline is inside the lease. |

The current writer registry and Standard workflow leave three integration
dependencies.

1. `WriterIdentity` now includes the provisioning ID and distinct root and
   data EBS IDs. Resolve authenticated data-volume lineage, AZ ID,
   generation and creation metadata for the same writer.
   The fence must bind the source, candidate, lease, data volume and
   retention readback that predates verified termination, with durable
   exclusion of source reentry. An EC2 `NotFound` is insufficient here.
2. The workflow at the inspected commit can restart SQL in place and still
   awaits a replacement binding resolver and physical fence verifier.
   `EffectIntent.target` requires an existing `WriterIdentity` and
   one mutation per permit. Agree how the launch intent represents a
   reserved candidate before it has an instance/root ID. The launch target
   passed to `grant` identifies the source instance and root, the data
   volume, and the reserved AZ and provisioning token. Attach and host
   effects carry the candidate instance and root, data volume, AZ ID and
   provisioning token. Consume the technical effect digests to reconcile
   each intent before admitting the next effect.
3. The current IAM grants cover the authority and incident keys and existing
   observation and service-restart commands. For replacement, scope a gateway
   policy to the same table with `GetItem`/`PutItem` on
   `sql-operation#*`, regional EC2 describes, launch and creation tags
   for the pinned template, `iam:PassRole` for the existing SQL instance
   role, `AttachVolume` for the authorized data EBS and isolated candidate,
   and SSM send/read for the pinned recovery-volume document and target.
   Grant EC2 readback of the destination ENI and allow its launch-time tags.
   The coordinator retains its own authority, fencing and DLM tag permissions.

The existing `sql_health_probe` infrastructure remains with the coordinator.
The host bootstrap uses its generated local setup credential for this
operation. TLS provisioning, probe/readiness admission, application access,
DNS and ECS remain separate. This increment ships the adapter and document
source. Installing the document and gateway and connecting the callbacks
require the joint integration.

## Qualification

The offline suite simulates lost EC2, SSM and DynamoDB acknowledgements,
duplicate and racing starts, invalid authorization, absent source fence,
invalid storage and uncertain host completion. First AWS qualification
must check the launch template and SG readbacks, SSM command discovery and
both EC2 attachment views, durable source exclusion and authorized dispatch,
and a real SQL Express attach on a crash-consistent original XFS volume.
Measure recovery time and verified data with the coordinator's promotion
criteria before allowing application traffic.
