# Technical timeline of recovery operations

Each technical receipt records when its effects were requested, acknowledged
and observed, the times AWS reported for them, and the step durations measured
on the host. The facts stay in the existing `sql-operation#<digest>` receipt.
Nothing new is added: no table, log group, metric, agent or service. The
coordinator owns the incident timeline, promotion, global RTO and closure. It
reads these facts by `evidenceRef` and correlates them with its own.

## Receipt record

`timeline` sits beside `dispatches` and `observations` in the receipt row. It
never changes an observation, its `evidenceSha256`, a dispatch `effectSha256`
or the dispatch `requestedAt` that the coordinator already reads.

| Field | Meaning |
| --- | --- |
| `started` | Adapter clock at the first receipt write. A repeated `START`, a `POLL` or a gateway restart keeps it. |
| `dispatches.<effect>.requestedAt` | Adapter clock, written before the single permitted call. |
| `effects.<effect>.acknowledgedAt` | The service answered the call with an identifier, a success or a definitive typed failure. |
| `unconfirmedAt`, `remoteCode` | The call raised without confirmation, for example a lost response, a timeout or an issuer refusal. `remoteCode` keeps the issuer's bounded code. Only readback can settle the effect. |
| `runningObservedAt` | First readback of the candidate as `running` while SSM did not yet report it online. |
| `observedAt` | First readback that proved the effect. The effect finished at or before this time, and the polling interval adds lag. |
| `confirmed` | UTC times reported by AWS: EC2 `launchTime`, EBS `createTime` and `attachTime`, and SSM `executionStartedAt` and `executionEndedAt`. A time AWS omits is absent and never estimated. |
| `host` | The host command's own timings, described below. |
| `hydration` | One `DescribeVolumeStatus` sample of a snapshot volume. `progressPercent` and `estimatedSecondsRemaining` appear only while AWS reports them. No step waits for hydration. |
| `completedAt` | Adapter clock when the terminal outcome was recorded. |

Adapter times are epoch seconds from the gateway clock. Every fact is
first-write-wins. A repeated `START`, a `POLL`, a duplicate invocation or a
later reconciliation never overwrites a fact and never counts as another
execution. An acknowledgement that carries a remote identifier is saved with
that identifier, as before. A fact that would need a write of its own is
best-effort: an acknowledgement without a remote identifier, an unconfirmed
call or the first `running` readback. A lost best-effort write leaves the
effect and its reply unchanged, and the fact is reported as absent.

## Execution, waiting, retries and reconciliation

- The adapter dispatches each effect once under the coordinator's permit. The
  AWS SDK makes one attempt per request, so there are no hidden retries. The
  coordinator's repeated `START` addresses the same effect. Its reply keeps the
  original `startedAt`. A terminal reply also keeps a fixed `durationMs` and
  `completedAt`.
- Waiting is the interval from `requestedAt` or `acknowledgedAt` to
  `observedAt`. `runningObservedAt` separates EC2 boot from SSM registration.
  Host steps report device visibility, engine start and first connection.
- The projection reports the acknowledgement as `RECORDED`, `UNCONFIRMED` or
  `NOT_RECORDED`. `reconciledByReadback` is true when an observation settled
  an effect without a recorded acknowledgement.
- The host `mode` reports how a command settled its mutation:
  - `EXECUTED`: the command ran the mutation.
  - `VERIFIED`: the command found the mutation complete and only checked it.
  - `RECONCILED`: the command settled an interrupted earlier run from its
    local journal and readback, and completed only the remaining idempotent
    steps.

## Host timings

The success receipts of `prepare-storage`, `recover-database`, `apply-schema`,
`activate-runtime` and `start-backups` carry an optional `timings` field. It
contains:

- `startedAt`: the host UTC time, in milliseconds.
- `mode`: how the command settled its mutation.
- `stepsMs`: the duration of each step.
- `totalMs`: the duration of the whole command.
- `databaseStagesMs`: present only when SqlBackup ran.

Step durations come from the host's monotonic clock, and steps never overlap.
The adapter accepts at most 16 entries. Names must match `[A-Za-z]{1,32}` and
values must be integers from 0 to 86,400,000 ms. A receipt that breaks these
limits is invalid (`SSM_HOST_RECEIPT_INVALID`) and leaves the effect unsettled,
like any other malformed receipt. Valid timings move into the
timeline, and results and evidence keep their earlier shape. A receipt without
`timings`, such as one from an earlier image, is still accepted. Failure
receipts and TLS receipts keep their exact fields.

| Command | Steps |
| --- | --- |
| `prepare-storage` | `device` waits for NVMe visibility. `storage` identifies the device, checks XFS or creates the filesystem on a new volume, mounts it and checks the mount. |
| `recover-database` | `config` and `tls`, then the engine steps. Next comes `database` (attach, create or S3 restore), or `layout` and `checkdb` when reconciling. It ends with `cleanup` for an S3 source and `probe`, which sets up the health-probe principal and checks its grants. |
| `apply-schema` | `tls`, the engine steps, `preflight`, `schema`, `principal` and `verify`. |
| `activate-runtime` | `tls`, the engine steps, `secret`, `preflight`, `activation` and `verify`. It ends with `admission`, which opens a new physical runtime-login connection and runs the API's admission query. |
| `start-backups` | `credentials` (new setup only), `timer`, and `firstRun` for the backup run of this command. The mode describes the producer setup. |

The engine steps are:

- `engineSetup`: the first SQL Server setup only.
- `engineStart`: from the start request until systemd reports the unit active.
- `firstQuery`: until the first authenticated query.

The `tls` step validates the installed pair: the chain to the pinned CA, the
hostname, the certificate profile and the key match. The SQL Server packages
are baked into the image, so no step installs packages.

SqlBackup measures `databaseStagesMs` with its own `Stopwatch`:

- An S3 restore reports `manifest`, `download`, `sha256`, `header`,
  `verifyOnly`, `restore`, `layout` and `checkdb`.
- An original, snapshot or empty volume reports `attach` or `create`, then
  `layout` and `checkdb`.

## TLS effects

Each TLS effect is measured as follows:

- **Key and CSR generation:** the SSM execution window of `prepare-sql-csr`.
- **KMS issuance:** the issuer call between `requestedAt` and
  `acknowledgedAt`. Its receipt readback sets `observedAt`.
- **Installation:** the SSM execution window of `install-sql-certificate`. In
  maintenance the same window covers renewal, including SQL restart and
  readiness. The code shows the result: `TLS_INSTALLED`, `TLS_RENEWED` or
  `TLS_ROLLED_BACK`.

CloudWatch keeps the issuer's Lambda log events for
`sql_tls_issuer_log_retention_days` (14 by default).

## Projection

`operation_timeline(row)` in `recovery_adapter.py` is a pure function of a
receipt row and calls no AWS API. It returns the document version
`sql-operation-timeline.v1` with these fields:

- **Correlation:** `evidenceRef`, `environment`, `incidentId`, `attemptId`,
  `operationId`, `operation`, `mode`, `activeGeneration`,
  `candidateGeneration`, `provisioningId`, `instanceId`, `volumeId`,
  `sourceKind` and `sourceRef`.
- **Outcome:** `status`, `code`, `startedAt`, `completedAt` and `durationMs`.
- **Effects:** listed in request order, each with its facts and with
  `durationsMs`:
  - `untilAcknowledged`: from the request until the service acknowledged it.
  - `untilObserved`: from the request until readback proved the effect.
  - `execution`: the SSM execution window.
  - `observationLag`: from the confirmed end until readback.
- **Source:** `recoveryPoint`.

In MAINTENANCE there is no recovery source. `sourceKind` is null, and
`sourceRef`, `provisioningId`, `instanceId` and `volumeId` name the registered
writer.

A duration exists only between two recorded points. A negative cross-clock
interval is omitted. The projection contains no effect parameters, secret
references, SQL text, connection strings or backup content. Do not use incident,
operation or resource IDs as CloudWatch metric dimensions.

## Recovery points and limits

| Source | Point facts |
| --- | --- |
| Original EBS | `EBS_CRASH_CONSISTENT_AT_FENCE` and the fence's `sourceTerminationObservedAt`. The last write happened at an unknown time at or before that observation. |
| EBS snapshot | Snapshot ID, `snapshotStartedAt`, `snapshotAgeSeconds` at selection and `EBS_CRASH_CONSISTENT`. |
| S3 backup | Exact manifest and backup versions, SHA-256, `backupStartedAt`, `backupCompletedAt`, `backupAgeSeconds` and `SQL_COPY_ONLY_FULL_BACKUP`. The host's SHA-256, `VERIFYONLY`, restore and `CHECKDB` stages follow. |
| Empty volume | The initialization decision (`sourceRef` and `decisionRef`). No data is recovered. |

These facts have limits:

- A point's age at selection is not a demonstrated RPO. Demonstrating RPO
  requires the coordinator to compare the point with the last write accepted
  before the failure.
- [Backup Health](../../../docs/sql-incident-coordinator.md#backup-health) owns
  the last verified recoverable point.
- The candidate's technical preparation time is not the global RTO. The global
  RTO ends after the coordinator's promotion, DNS update, ECS reconnection and
  functional verification.
- The adapter never declares the system recovered.
- Operations can overlap, so their durations do not add up to the incident
  total.

## Coordinator use

- Read the receipt with the existing strongly consistent `GetItem` on
  `evidenceRef`, then pass the row to `operation_timeline`. This needs no new
  permission.
- Merge effects into the incident timeline by `requestedAt`. Use `confirmed`
  times for AWS phases and adapter times for waiting and readback.
- Terminal replies add `completedAt`. Their `durationMs` no longer grows when a
  reply is read again.

## Cost

The timeline is stored and expires with its receipt item. It adds less than
about 1 KB per effect. At most one extra small conditional write per effect is
needed, for:

- an acknowledgement without a remote identifier,
- an unconfirmed call, or
- the first `running` readback.

## Qualification

Offline suites cover these cases:

- timestamp and duration coherence;
- repeated `START`, `POLL` and lost AWS and DynamoDB acknowledgements;
- readback reconciliation and partial and interrupted host runs;
- `FAILED`, `BLOCKED` and `UNKNOWN` outcomes;
- missing AWS times and invalid host timings;
- the absence of secrets in the projection.

A local lab on 2026-11-28 used SQL Server Express 16.0.4305.5 on a small
database. It recorded the SqlBackup stages of a real backup and restore, and it
validated the real `apply-schema` and `activate-runtime` timing receipts with
the adapter's own checks. AWS qualification must still confirm the times that
EC2, EBS and SSM report, the hydration samples, and the alignment of host,
gateway and AWS clocks.
