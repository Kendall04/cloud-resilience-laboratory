# SQL incident coordinator

The DEV Step Functions Standard workflow consumes the detector's EventBridge
events, coordinates diagnosis and can recover the existing DEV writer
or prepare an isolated replacement. The
[ASL definition](../terraform/infra/security/sql-incident-coordinator.asl.json.tftpl)
is rendered directly by the existing [Security Terraform root](../terraform/infra/security/sql-incident-coordinator.tf).

Explicit owner requests also use this workflow. `initializeWriter` reserves an
empty laboratory and commissions its first writer through the Storage & TLS
adapter, as described in the [writer authority](sql-writer-authority.md#commissioning-and-retirement).
The lifecycle loop allows about 30 minutes; a longer run is resumed by starting
the same request again. `retireWriter` records,
dispatches and reconciles the exact runtime teardown authorized by the operator.
`continueIncident` and `discardCandidate` act on one ended incident, as
described under [continuation](#continuation-after-an-ended-execution) and
[discard](#discarding-a-candidate).
The [native lifecycle procedure](../terraform/docs/native-dev-lifecycle.md)
defines the bindings and barriers. The EventBridge rule continues to forward
incident envelopes only. Separate scheduled inputs run operator review and
certificate observation on the same machine.

```mermaid
flowchart TD
    Event["EventBridge SQL writer incident"] --> Admit["Check scope, freshness and writer authority"]
    Admit -->|Obsolete or invalid| Reject["Reject"]
    Admit -->|Eligible| Claim["Conditionally claim incident ID in DynamoDB"]
    Claim -->|Already owned| Duplicate["Ignore duplicate"]
    Claim -->|Owner confirmed| Observe["Read SSM connection and observe host within budget"]
    Observe --> Diagnose["Collect fresh SQL, EC2 and ECS evidence"]
    Diagnose -->|Retryable| Wait["Wait 30 or 60 seconds"]
    Wait --> Admit
    Diagnose -->|SQL verified healthy| Close["Record transient resolution"]
    Diagnose -->|Authority changed| Reject
    Diagnose -->|Qualified service start| Start["Authorize one SQL service start"]
    Start --> Verify["Reconcile and verify strict SQL"]
    Verify -->|Healthy| Recovered["Record service recovery"]
    Verify -->|Failed or unconfirmed| Review
    Diagnose -->|System or guest failure| Instance["Observe AWS recovery or reconcile one guarded guest reboot"]
    Instance -->|Confirmed SQL stopped| Start
    Instance -->|EC2 and SQL verified| Recovered
    Instance -->|Incomplete or unsafe| Review
    Diagnose -->|Terminated source or suspected AZ impact| Reserve["Reserve replacement and admit recovery point"]
    Reserve --> Launch["Prepare isolated instance and data with START/POLL"]
    Launch -->|Prerequisite missing or outcome uncertain| Review
    Launch -->|Database verified| Candidate["Persist candidate and technical receipts"]
    Candidate -->|Promotion available and enabled| Promote["Fence, reserve writer and advance recorded effects"]
    Candidate -->|Disabled| Notify
    Promote -->|ECS, SQL, KMS and backups verified| Recovered
    Promote -->|Blocked or uncertain| Review
    Diagnose -->|Recovery disabled| Disabled["Record disabled recovery handoff"]
    Admit -->|Admission unavailable after retries| Review["Record incomplete diagnosis or escalation"]
    Diagnose -->|Unresolved within budget| Review
    Disabled --> Notify["Reserve and attempt one SNS publication"]
    Review --> Notify
    Notify -->|Acknowledgement missing| Failure["Record uncertainty and raise workflow failure"]
```

## Admission, ownership and closure

The EventBridge rule matches the account, region, DEV environment, source,
event type and schema. It keeps the full original envelope, retries delivery
at most twice and drops a delivery after 120 seconds. The workflow first
invokes `admitSqlIncident`. It validates the incident ID, scope, writer
identity, generation, authority version and event freshness. A first delivery
that fails admission ends in the execution history and sanitized diagnosis
log. It cannot consume the ID of a later fresh delivery. A valid event blocked
by a lease or unreconciled effect can own a journal entry and wait for
reassessment. The workflow records an explicit incomplete outcome when the
diagnosis function is unreachable across the transport retry budget.

The journal lives in the writer table under `sql-incident#<incidentId>` for
the lifetime of the table. Its conditional put gives the execution ARN sole
ownership of that key. A strongly consistent read reconciles a lost claim or
terminal-write acknowledgement. Another execution stops at the journal claim.
The role cannot access the registry or detector partition keys. The claim and
all journal updates leave both writer counters intact.

For each assessment, the workflow invokes the existing detector Lambda and
uses the exact admitted instance for direct SSM calls. Run Command uses the
pinned parameterless document, a 30-second delivery deadline and a 10-second
plugin execution limit. It polls up to four times at four-second intervals,
including eventual visibility of a command. The dispatch is skipped once
`hostDispatchBefore` passes. A failed or uncertain dispatch is assessed with
missing host evidence. A new assessment starts from the original event and
clears the earlier SSM evidence. SSM and all other calls have task timeouts.

Admission is repeated after each wait. The diagnosis rechecks the authority
before and after collecting live observations. At most three assessments run,
with waits of 30 and 60 seconds and the original event deadline in effect.
The execution timeout is two hours. The journal records the execution ARN,
the first observation, incident confirmation, admission, diagnosis and closure
times, along with diagnosis, repair outcomes and notification
state. Only a fresh coherent SQL result can close a transient incident.
An admitted incident superseded by authority is recorded as `rejected`.
The outcomes `escalated`, `incomplete`, `recoveryIncomplete` and
`recoveryDisabled` require review.

## Observability and escalation

The coordinator writes state transitions to CloudWatch Logs for 14
days with execution data excluded. The journal maps the incident ID to the
execution ARN, and the detector logs diagnosis evidence with the incident ID.
Standard execution history contains the original event and integration
responses. Restrict execution history access to the existing operator
boundary. The event and probe contract carry identity, fixed codes and
timestamps. Keep credentials and SQL output out of the event and SSM document.

Verified recovery, blocked/failed repair and intervention outcomes conditionally
reserve one notification before calling
the existing encrypted DEV SNS topic. Acknowledgement yields `accepted`;
publication errors yield `unknown`. An interrupted reservation remains
`reserved`. There is no workflow retry of publication. An aggregate
CloudWatch alarm covers failed EventBridge deliveries and failed, timed-out
or aborted executions, including unconfirmed journal or notification writes.
The aggregate alarm is separate from the correlated incident message.
SNS acceptance is distinct from subscriber delivery.

When the gateway is installed, EventBridge runs an operator review every
30 minutes. It queries the keys-only `incident-status` index on the existing
writer table and confirms stale claim owners with Step Functions. A terminal
execution with an open claim is recorded as `interrupted`. An overdue execution
without a terminal result stays open. Expired effects, incomplete promotions
and outstanding retirement are also visible through the same review. The
review never mutates the writer or clears authority. It reserves one notice
per finding and suppresses a repeated alert for already signaled unfinished
work. Monitor deliveries use the same failure alarm and SNS topic.

Use the read-only timeline with DEV operator credentials and the exact
incident ID.

```powershell
python -m scripts.sql_recovery.incident_timeline --account $Account --region $Region --incident-id $Incident
```

The timeline correlates DynamoDB with Standard history without execution
payloads, B's verified technical effect receipts, and promotion milestones
including fencing, endpoint change, ECS reconnection and functional proof.
It distinguishes diagnosis, repair through closure and time to verified
service. A requested effect stays distinct from one with a verified readback.
The selected snapshot or SQL backup is dated at selection, and its age is a
property of that recovery point rather than a measurement of lost data.
Live protected work is read only when it belongs to the same execution. A
continued incident also names its continuation execution and how many
continuations it took; that execution's own history is read separately.
Standard history is available for 90 days after closure. Journal and receipts
remain in the existing table for investigation and for unfinished work.
[Standard execution history](https://docs.aws.amazon.com/step-functions/latest/dg/concepts-view-execution-details.html)

Review `pending`, `reserved` and `unknown` against the execution and SNS
evidence before manually notifying. The workflow publishes at most once when
its reservation is certainly committed. Use the same incident journal to
reconcile interrupted work. Automatic redrive is outside the contract.

## Scheduled TLS maintenance

The gateway observes the active public certificate once a day (06:00 UTC) using
the existing identity-scoped read-only SSM document. It reads the expiry of the installed
Storage & TLS leaf and keeps the latest observation under `sql-tls-health`.
The default renewal window is 30 days, with a critical threshold at 7 days.
Both are configurable on `sql_service_recovery_binding`. An unresolved
observation is recorded as unknown, and a writer change discards in-flight
observations. Busy authority and active incidents defer renewal. An approaching
expiration while deferred and an expired certificate require operator review.

A second daily schedule (06:30 UTC, after that observation) sends
`renewWriterTls` to the lifecycle gateway when
`tls_maintenance_enabled` is set on the replacement binding (it also needs the
lifecycle and the manifest's `tls_plan`). The
[maintenance flow](../scripts/sql_recovery/maintenance.py) reads the expiry
recorded under `sql-tls-health`, never a certificate it issued itself. Until the
current writer has an observation (right after a promotion) it answers
`TLS_EXPIRY_UNCONFIRMED` without effects. To renew by hand, start
`{"operation":"checkWriterTls","scheduledAt":"<UTC timestamp>"}` first: the
monitoring operations accept only that scheduled envelope. A certificate outside the renewal window ends
as `CURRENT` without a lease or effects. A due one acquires a lease of the
registered writer, with writer and generation unchanged, and runs three
`MAINTENANCE` operations of the technical adapter under that one lease:

| Step | Result |
| --- | --- |
| `pause_sql_backups` | Stops the producer timer and inhibits new jobs. `BACKUPS_PAUSED` continues; `BACKUP_JOB_ACTIVE` skips the renewal and goes straight to resume. |
| `renew_sql_tls` | CSR, KMS issuance and installation on the same host. `TLS_RENEWED`, or a confirmed `TLS_ROLLED_BACK` that keeps the previous certificate. |
| `resume_sql_backups` | Clears the inhibition and restarts the timer. Always runs after a settled pause, also after a deferral or a rollback. |

Every remote effect is a single permit recorded as the writer's pending intent
before dispatch and settled only from the adapter receipt. An uncertain effect
keeps the lease, the intent and the paused producer, and the workflow polls;
it never resumes over an unsettled effect. A busy writer (pending intent or a
live lease) defers with `TLS_RENEWAL_DEFERRED_PROTECTED_WORK`, and a deferral
by a running backup ends as `TLS_RENEWAL_DEFERRED_BACKUP_ACTIVE` after the
resume. The next daily run tries again. When an execution ends after a
settled pause and before the resume, for example because its window closed,
the writer's last effect still names a maintenance step. The next run then
repeats the sequence even for a current certificate: the host answers
`TLS_RENEWAL_NOT_DUE` without restarting SQL and the producer is resumed.
An effect that the ended execution left pending is first read back under that
execution's own token, once Step Functions reports it terminal; it is never
dispatched again.

The renewal's own deadline ends six minutes before the lease, so time remains
to resume. The issuer signs only before that deadline, under the live lease and
the exact pending intent, and runs for at most 45 seconds. An issuance without
a receipt two minutes after the deadline is therefore settled as
`TLS_ISSUANCE_NOT_APPLIED`, also when the issuer refused it, instead of staying
pending. A renewal that ended without sending the certificate install never
touched SQL, so the producer is resumed in the same run and the result reports
the renewal's code. Only a sent install keeps the producer paused until its
result is read back. If an execution still ends with the producer paused and
nothing pending, the monitor reserves one `SQL_BACKUPS_PAUSED` notice and
Backup Health turns unhealthy once the pause allowance is exceeded.
Retain `Encrypt=Mandatory`,
`TrustServerCertificate=False` and `sql.demo.internal`.

The maintenance resumes the producer once the host confirms the renewed
certificate with its own strict SqlClient query against the CA and hostname.
It does not check ECS connectivity before resuming: the leaf keeps the same CA
and hostname, and the detector probes the ECS database path every minute, so a
broken path opens an incident. ECS reconnection after a renewal is measured
during the AWS qualification.

## Backup Health

Every 30 minutes the schedule sends `checkSqlBackups` to the same monitoring
path. The [check](../scripts/sql_recovery/backup_health.py) reads S3 with the
reader that a restore uses, so a copy counts only when its schema 2 manifest,
the active writer's generation and lineage, the exact object versions, the
length, the SHA-256 and the KMS key all verify. A timer, a SQL command or an
object in S3 alone never counts. The check reads the last four hours first and,
when it finds no copy there, the last 72 hours, so an older copy is reported
with its real age; a copy older than that reads as missing. Both stay
unhealthy. The result is stored under
`sql-backup-health` with the last verified point (manifest and backup versions,
hash, size, start and completion, generation and backup key). The DEV operator
role can read that row.

| State | Meaning | `BackupUnhealthy` |
| --- | --- | --- |
| `healthy` | A verified copy of the active writer is at most 120 minutes old. | 0 |
| `awaiting` | A new writer has no copy yet and was activated within that threshold. | 0 |
| `paused` | An authorized maintenance pause while the newest copy is at most 180 minutes old (threshold plus the 60-minute allowance). | 0 |
| `stale` | No verified copy within the threshold, including a pause past its allowance (`BACKUP_PAUSE_EXCEEDED`) or a promotion. A longer pause stays `stale` until a new copy. | 1 |
| `invalid` | A recent copy failed verification and no valid copy is recent enough. | 1 |
| `unknown` | Access denied, KMS or a transport error: never read as success or absence. | 1 |

Both durations are binding parameters (`backup_stale_minutes`,
`backup_pause_allowance_minutes`); the four hours that recovery admits are a
separate limit. Each check publishes `BackupUnhealthy` and `BackupAgeSeconds`
in the Embedded Metric Format of the function log. The
`demo-dev-sql-incident-coordinator-backup-health` alarm fires after two unhealthy
half hours, or when no check reported, and its OK transition reports recovery.
CloudWatch notifies only on state changes.

Plan tests on those numbers. A producer stopped right after a copy turns the
state `stale` at the first check past 120 minutes, and the alarm follows two
checks and one evaluation later: 3 hours 10 minutes in the AWS qualification,
not 150 minutes. A renewal pause of a few minutes with a fresh copy stays
`healthy`; `paused` appears only when the newest copy is already past the
threshold. A retired or empty lab reports healthy, so its OK transition is not
evidence of a new copy.

The existing host observation now also returns the producer's last attempt.
A failed attempt, or one still running after 15 minutes, is reserved once as a
notice (`BACKUP_PRODUCER_FAILED_<code>`, `BACKUP_PRODUCER_OVERRUN`) even while the
previous copy is still fresh. So is a recent copy that failed verification
(`BACKUP_COPY_INVALID`), also while an older valid copy keeps the state healthy. The stored state keeps
the producer unit, its last attempt and the verified point apart, and it never
claims a restore: only a recovery demonstrates one. The age of the point is not
a demonstrated RPO. Backup Health only observes and never pauses, replaces or
promotes a writer.

S3 copies expire by age (`sql_backup_retention_days`, seven days by default)
whether or not newer copies exist. Backup Health turns unhealthy after two
hours without a verified copy, long before the last one can expire, so
retention is never the first signal.

Notices and alarms go to the DEV Shared `alerts` SNS topic. It sends email only
when the external `alert_email` input creates its subscription and the
recipient confirms it.

## Recovery handoff

The terminal journal contains `sql-incident-diagnosis.v2` under `diagnosis`,
the service result under `recovery`, the EC2 result under
`instance_recovery`, the replacement and promotion results under
`replacement` and `promotion`, and an
`outcome.handoff` selector.

| Handoff | Evidence that selects the branch | Behavior |
| --- | --- | --- |
| `startSqlService` | Stopped service, healthy EC2/EBS, verified data mount and quiescent host | Run the [service recovery gateway](sql-service-recovery.md) when the binding is enabled. |
| `recoverExistingInstance` | Eligible system failure or a corroborated guest failure with safe local evidence | Observe [native EC2 recovery or reconcile one guarded reboot](sql-instance-recovery.md). Reboot requires explicit enablement. |
| `evaluateSameAzReplacement` | Current EC2 evidence confirms that the source terminated | Evaluate the original protected volume first, then compare admissible snapshots and backups. Explicit enablement is required. |
| `evaluateCrossAzReplacement` | Suspected AZ impact backed by impaired host and zone signals | Evaluate eligible snapshots and backups for a healthy destination. Explicit enablement is required and promotion requires independent fencing. |
| `promoteVerifiedCandidate` | Storage & TLS has verified the candidate database and the gateway rechecked isolation | Keep the candidate reserved and continue in the same execution when promotion is enabled. |
| `reconcilePromotion` | Promotion blocked or an effect remains unresolved | Keep the reservation and reconcile the exact action from the writer item and the incident journal. |
| `reviewReplacement` or `reconcileReplacement` | Blocked or failed result, or unresolved effect | Inspect the journal, authority and technical receipts using the recorded attempt. Preserve exclusion when candidate resources or effects may exist. |

## Isolated replacement

The gateway strongly reads the incident claim and freezes the source,
destination, deadline, authority version and deterministic attempt ID. It uses
the Storage & TLS `prepare_sql_instance`, `prepare_recovery_volume`,
`provision_sql_tls` and `recover_database` operations. Each effect binds the exact parameters to the
writer and candidate. `START` can dispatch one effect. `POLL` reads the
technical receipt and checks AWS inventory. A timed-out START goes directly
to POLL. A new START requires confirmed absence of a dispatch or an explicitly
unstarted next effect. Replacement has one 25-minute permission window and at
most 36 waits of 15 seconds shared across the operations.

Same-AZ reuse requires exact positive EC2 termination, a prior
`recordSqlRetention` observation on the registered writer, and verified
detachment and provenance of its EBS volume. The gateway retires the exact
active DLM selector under a separate effect and confirms its removal before
attach. EC2 `stopped`, missing inventory and timeout cannot fence a writer. The
coordinator observes terminal fencing and can stage a Cross-AZ copy in the
isolated management group while source fencing remains unverified.

A termination is observed once and recorded: in the plan when it was seen
while planning, otherwise in the fence step's evidence. Every later step
rebuilds the same fence from that record and never reads EC2 again, which
stops listing a terminated instance about an hour later. A continuation hours
after the termination therefore resumes the same promotion. An incident that
opens after the writer has disappeared from EC2 has no termination to record
and escalates; `retireWriter` then removes what is left.

Cross-AZ uses a completed snapshot from the approved DLM policy, writer and
activation window with the configured maximum age and correct key. S3 uses
the exact manifest and backup versions from the active generation. The adapter
rechecks current version status, KMS key, checksum and length before creating
an encrypted blank volume and again before attachment and restore. The newest
eligible recovery time wins among the admitted copies, with a native SQL
backup preferred on a tie. If S3 is enabled and permissions or KMS prevent
qualifying a potentially newer backup, planning records uncertainty.
Data committed after a chosen point can be lost. A partially prepared
candidate keeps its source and never triggers a new attempt automatically.

Candidate TLS uses three separately authorized effects for CSR preparation,
certificate issuance and installation. The issuer independently verifies the
immutable `sql-tls-auth#…` projection and the current pending authority
before signing. The installation receipt binds the leaf, CA, candidate
and volume and becomes the authenticated `TlsHandoff`. If the issuer binding is
absent, the workflow stops after a verified mount and retains both receipts.

The `sql-replacement-continuation.v1` checkpoint binds the source and candidate
generations, candidate EC2/AZ/provisioning/root/data IDs, binding hash, source
point, technical receipt keys, database evidence digest, certificate hash and
any verified source fence. A prepared candidate is recorded as
`candidateAwaitingPromotion` until an authorized continuation takes over.
The detector uses certificate- and hostname-validating `Encrypt=Mandatory`
for the SQL Server 2022 Linux engine. Storage & TLS enforces TLS 1.2
on the server. AWS qualification still verifies the approved CA and leaf.

## Writer promotion and ECS verification

Promotion opens a separate 20-minute mutation window on the original
reservation. It uses the same candidate, operation receipts, authority
version and incident execution even when the preparation lease has expired.
Step Functions checks up to 60 times at 12-second intervals. An uncertain
effect keeps its pending intent and the replacement hold. Readback may settle
that effect after expiry. A failed check after traffic can write leaves the
candidate reserved and requires reconciliation against its existing state.

1. Revalidate the candidate and require positive fencing. Autonomous
   termination is eligible only for an already stopped writer with EC2
   `Server.ScheduledStop` and corroborated status. The gateway checks exact
   instance, root and data volume identity, EBS retention and encryption,
   termination protection, scheduled operations and volume modifications.
   It requires an admissible prepared recovery point before recording one
   termination intent. After dispatch, only positively verified
   `terminated` establishes fencing. Operator stops, timeouts and AZ
   suspicion cannot grant that effect. A promotion is reserved only when one
   of these fences is available at that moment; otherwise it answers
   `SOURCE_FENCE_UNVERIFIED` (or `SOURCE_TERMINATION_NOT_AUTHORIZED`) and
   changes nothing. A fence lost after the reservation, before any effect,
   gives the promotion back. Either way the candidate stays awaiting
   promotion, so a later continuation, a discard or a retirement can resolve
   it instead of the writer staying blocked.
2. Revalidate the original recovery point after fencing and reject the
   candidate if a newer qualified copy supersedes its data. Check the
   candidate attachment, SQL integrity receipt and pinned leaf/CA identity.
   The stored promotion reservation identifies the only candidate allowed
   to activate the runtime login.
3. After the runtime activation receipt, attach the service security group
   to the exact candidate ENI. Change the private `sql.demo.internal` A record
   with a transactional delete of the exact old record and create of the new
   record. Use Route 53 `INSYNC` if the change ID is known. An acknowledged or
   lost response must converge to the correct authoritative record, and the
   tasks must independently resolve the new address after the prior TTL.
4. Commit the new generation while retaining the reservation. Verify each
   running ECS task against the current inventory and matching task
   definition, including its DNS result and actual SQL endpoint. The
   detector also makes a new certificate-validated SQL probe and verifies
   the data EBS mapping. The API validates both a pooled and a new physical
   connection and clears a stale local pool for a subsequent attempt.
5. Verify SQL and KMS readiness and decrypt a recovered sample when present.
   One ECS task performs an API write and read in a transaction that always
   rolls back, including on replay. Retire the old DLM selector, select the
   new active data volume and verify the first native backup with Storage &
   TLS `start_sql_backups`. A DLM run that had already targeted the old volume
   still completes its snapshot: the DLM role authorizes any encrypted SQL data
   volume of the lab, not only the one carrying the selector at that moment. Recheck task connectivity before recording
   `recovered` and releasing the reservation.

ECS reconnects naturally through the stable endpoint and keeps the existing
credentials. The DEV application refuses an IP-based writer configuration
even if a delivery attempts to pin one. The coordinator requires stable ECS
inventory around its checks and leaves service and ALB changes with delivery.

The technical adapter provides the candidate preparation receipts,
`activate_sql_runtime` in `RECOVER` mode for the reserved candidate and
`start_sql_backups`. Without the manifest's `runtime_secret` binding the
promotion stops with `STORAGE_RUNTIME_ACTIVATION_UNAVAILABLE` before fencing
or runtime writes.

## Continuation after an ended execution

An execution can end while the writer still holds its work: an operator stop,
an exhausted readback budget, or `candidateAwaitingPromotion` before promotion
was enabled. The monitor reports it. An operator then starts the same state
machine with `{"operation":"continueIncident","incidentId":"<64 hex>"}`; the
input contains only those two fields and the request runs in the lifecycle
loop, so it needs `lifecycle_enabled` on the replacement binding.

The [continuation](../scripts/sql_recovery/continuation.py) keeps the ended
execution's authority token. The attempt, the technical receipts, the
authorization references and the effect sequence stay the same, so no intent or
epoch is reissued. Before acting it requires a terminal Step Functions status
for that execution and for any earlier continuation. An execution whose history
aged out is not proof. It then claims the incident journal with a conditional
write (`continuation_execution`, `continuations`), so one execution at a time
acts for the token, and at most three continuations follow one incident.

| Writer state | Continuation |
| --- | --- |
| Pending effect | Readback only, through the same flow; never a new dispatch. |
| Preparation within its deadline | The remaining operations continue in order from their receipts. |
| Preparation past its deadline, or a recorded failure, nothing pending | The partial candidate is recorded as `sql-replacement-abandoned.v1`, with any volume already created for it. It keeps the hold, is never promoted or relaunched, and only [`discardCandidate`](#discarding-a-candidate) or `retireWriter` removes it. Without a confirmed launch the hold waits for review. |
| `candidateAwaitingPromotion` | Promotion reserves its own window and continues as usual. |
| Promotion whose window closed with nothing pending | A new 20-minute window for the same candidate and step; the workflow budget and the continuation limit bound it. |
| Promotion committed, journal still open | Only the journal is recorded as `recovered`; no effect runs. |
| Service start or guest reboot | The reconciliation of that flow, with the same request and token: readback only, never a second command. A verified result records `recovered` under `recovery`; an unconfirmed one keeps polling, and a failed or blocked one is reported for review. |

A completed promotion records `recovered`, the promotion receipt and the time
in the journal under the continuation's claim. The workflow does not publish a
notification for it; the execution output carries the result.

## Discarding a candidate

A candidate that can only be removed keeps the replacement hold, and the hold
keeps every new incident out of the writer. That is an abandoned candidate, or
one awaiting a promotion that cannot fence its source. An operator removes it
without tearing down the laboratory with
`{"operation":"discardCandidate","incidentId":"<64 hex>"}`, which runs in the
same lifecycle loop and reservation row as `retireWriter`.

The [lifecycle](../scripts/sql_recovery/lifecycle.py) admits the request only
when the hold belongs to that incident, no promotion was reserved, nothing is
pending and the incident's lease is over: expired, or held by an execution
that Step Functions reports as ended (an unknown or aged-out execution waits
for the expiry). `retireWriter` applies the same rule. Nothing ever moved to the
candidate: no DNS, traffic, generation or backup selection. The reservation
removes that lease in the same transaction, so the ended execution's token can
no longer act, and leaves the hold in place until the end. The
[plan](../scripts/sql_recovery/lifecycle_aws.py) then reuses the retirement
effects, one write-ahead permit at a time, scoped to the candidate's own
resources. ECS and the writer keep serving and are not drained.

| Effect | Scope |
| --- | --- |
| `terminate` | The exact candidate instance, after checking its tags, termination protection and that every disk except its root survives termination. |
| `waitForRootRelease` | The candidate's root volume, deleted with the instance. |
| `removeSelector`, `deleteVolume` | Only a data volume created for this candidate from a snapshot or an S3 backup. |

An original-volume candidate holds the writer's own data volume, which is
also its recovery source. That volume is never deleted: the operator stops the
candidate first, so SQL shuts down cleanly (`CANDIDATE_MUST_BE_STOPPED`
otherwise), and termination releases the volume. Snapshots and S3 backups are
never touched. At the end the gateway proves the candidate, its root and any
created volume are gone and that the writer's volume is intact, then clears the
hold. The writer keeps its identity, generation and data, and the next
incident can recover it. The result lists any other SQL host or volume still
present as `unregisteredResources` for review; it never deletes them. An
unfinished discard is reported by the monitor as
`CANDIDATE_DISCARD_UNFINISHED`. A later `retireWriter` is still possible.

## Infrastructure and operating cost

The Security [Terragrunt wrapper](../terraform/live/security/terragrunt.hcl)
installs the coordinator alongside the approved detector binding. Supply DEV
Shared's `alerts_kms_key_arn` output as `sql_coordinator_alerts_key_arn`.
The same binding switch controls the detector schedule and incident rule.
Qualify both rules, the document target tags, and notification delivery before
live commissioning. To retire the workflow, disable both rules, allow the
bounded executions to finish, reconcile outstanding journal states, and
retire the Security resources before dismantling Data and DEV Shared.

The EventBridge role can start only this state machine. The workflow role
can invoke the detector and the configured service gateway, access only incident journal keys, read
regional SSM status, run only the fixed document against tagged DEV SQL EC2
instances, publish only to DEV alerts with its exact key, and deliver its
CloudWatch logs. Preserve the `Role=sql`, `Project=demo`
and `Environment=dev` tags on future SQL instances that need host observation.
The scoped gateway owns service-start and the opt-in guest reboot permissions.
The [replacement binding](../terraform/infra/security/sql-replacement.tf) is
optional under `sql_service_recovery_binding.replacement` and defaults to
disabled. Stage the reviewed SSM document path and a manifest's absolute path
and SHA-256 in `document_path`, `manifest_path` and `manifest_sha256`. The
manifest contains the fixed Storage & TLS `Deployment` fields except
SSM document identity and the subnet/AZ fields, which are supplied respectively
by Terraform and `locations`. It also contains `instance_role_arn` and
`public_backup_config` as exact JSON text matching the bootstrap's config hash.
Use the Storage & TLS launch template, subnet, security group, snapshot policy
and EBS key outputs. Bind S3 with `s3_enabled=true` and the backup bucket,
prefix, key and retention outputs. Set `tls_plan` to the issuer's qualified
ARN and the TLS command document identity from `dev_sql_tls`. The gateway
receives the exact probe secret ARN and version from the detector binding. The
manifest and Terraform state carry only identifiers and public hashes.

Promotion requires the separate opt-in `promotion_enabled` under the
replacement binding. The manifest's `promotion` object binds Storage & TLS's
private hosted zone ID, the existing ECS cluster ARN, both service ARNs and
their task security group. Terraform enables the detector-to-task port
8081 route only for that configuration. The API restricts that port to the
private verification endpoint. Commission the initial A record and capture
the source address with `recordSqlRetention`. Keep both setup operations
within their owning infrastructure and commissioning workflows.

Commissioning a first writer does not depend on that opt-in. The lifecycle
grant carries the selector and generation tags, the candidate network groups
and the creation of the writer record that `initializeWriter` needs, so a lab
commissions the same way with `promotion_enabled=false`.

Build the gateway with the reviewed Storage & TLS source export using
`scripts/sql_recovery/package.py` with `--storage-source` pointing to
`operations/sql-backup` and `--replacement-manifest` pointing to that manifest.
The packager and Terraform check the adapter and command document provenance.
With replacement enabled, the gateway obtains scoped EC2, SSM, KMS and,
when configured, exact-version S3 and issuer permissions. It reuses the writer table, existing Lambda, workflow, SNS and
logs. Stage the binding and record retention during commissioning. Qualify the
actual IAM policy, EBS retention, host image, SSM document and TLS before
enabling replacement. Disable admission before retirement and reconcile partial
candidates against their durable identities before destroying Data resources.

In US East (N. Virginia), the scheduled checks add about 8,820 Standard
transitions per 30 days in steady state, or about USD 0.22 before the free
allowance. The two schedule delivery metrics in the existing alarm add about
USD 0.20. DynamoDB, Lambda, vended logs and SNS are usage-based. The schedules,
index and notices reuse the current coordinator and shared topic.
[Step Functions pricing](https://aws.amazon.com/step-functions/pricing/)
[CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/)

## Local simulation

```sh
python -I -B -m unittest discover -s operations/sql-recovery -p 'test_*.py'
dotnet test operations/sql-recovery/SqlIncidentDetector.Tests --no-restore
```

CI runs the Python suites of `scripts/tests/sql_recovery` and `operations/sql-recovery`
through `scripts/tests/run_recovery_ci.py`, and the detector tests as part of
`demo-api/terragrunt-demo.sln` in the .NET job.

The Python simulations load the deployed ASL template and run its reachable
states against deterministic Lambda, SSM, DynamoDB and SNS doubles. The .NET
tests exercise the diagnosis and admission code with separate doubles.
`python -I -B -m unittest discover -s scripts/tests/sql_recovery` includes the
joint replacement simulation against the adapter in `operations/sql-backup`
(set `SQL_STORAGE_ADAPTER_TEST_ROOT` only to test another reviewed export). It exercises
the actual adapter and its receipt protocol against AWS doubles, including the
issuer's authority check and simulated signing, SSM and S3 responses. IAM, KMS
signing, the host and SQL driver behavior on AWS require separate qualification.
The local SQL TLS harness can also exercise the private API endpoint and replay
using an optional cached Node.js image as a KMS double.
