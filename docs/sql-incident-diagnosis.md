# SQL incident diagnosis

The DEV detector Lambda also exposes a read-only diagnosis entry point. The
same SqlClient query, native EC2 metrics and optional ECS readiness report
are sampled again for each assessment. The incident's original signals explain
why investigation began. Current observations determine the classification.

## Admission and evidence

Invoke the detector ARN from the Security output `dev_sql_incident_diagnosis`.
The request includes the complete EventBridge envelope as `event`, the
one-based `attempt` and an `operation`:

1. Invoke with `operation: "admitSqlIncident"`. The Lambda checks envelope
   source, type, account, region, schema, writer identity, generation,
   authority version and event timestamps. It recomputes the incident ID and
   compares the writer with a strongly consistent DynamoDB read. The
   latest confirming observation is valid for the detector interval plus
   three minutes. An active lease or an unreconciled effect defers observation.
2. A `collectEvidence` result includes the exact instance ID, command document
   name, numeric document version and comment for this incident and attempt.
   The coordinator uses the direct SSM SDK integrations
   `getConnectionStatus`, `sendCommand` and `getCommandInvocation`. Read the
   connection status for the admitted writer, and send the parameterless
   [host observation document](../terraform/infra/security/sql-incident-detection.tf)
   only to that instance. Use the returned command ID for a bounded poll.
   Wait for a successful invocation or pass the missing evidence through
   after the poll deadline. Keep the SSM command timeout and polling budget
   within the `retryUntil` bound. It skips dispatch once `hostDispatchBefore`
   passes. The command observes the systemd units and pending job, bounded
   backup metadata, and the installed storage verifier's read-only result.
3. Invoke with `operation: "diagnoseSqlIncident"`, the same envelope and
   attempt, and optional `ssmConnection` and `hostInvocation` containing the
   direct AWS results. The workflow keeps these results inside its execution.
   Its IAM role scopes `SendCommand` to the exact document and tagged DEV SQL
   instances. The workflow submits only the admitted instance ID.
   The Lambda compares command ID shape, target, document version, comment,
   successful exit and freshness before accepting the fixed host result.
   A missing or mismatched command is unknown.
4. The Lambda runs current SQL/TLS and health probes and calls
   `DescribeInstanceStatus` for the exact writer. If a host check is impaired,
   it also checks that writer's AZ with `DescribeAvailabilityZones`.
   It reads the registry again before returning the decision. Any writer or
   authority change invalidates the result. A future mutator must separately
   acquire authority and repeat its safety checks.

The [Standard workflow](sql-incident-coordinator.md) admits events from the detector's bus rule
and keep caller-supplied JSON outside the SSM result fields. Those fields
cross a trusted workflow boundary and are structurally validated by the Lambda.
The detector role has EC2 read permissions and no SSM dispatch permission.

## Classification and strategy

| Classification | Evidence and recommendation |
| --- | --- |
| `transientResolved` | A fresh verified SQL query works and no current positive signal conflicts. Close without intervention. |
| `sqlServiceStopped` | A fresh host observation confirms SQL stopped. Recommend starting the existing service only with positive system, guest and EBS checks, clear maintenance, an idle backup and systemd job queue, and the registered provisioning ID and data mount verified. |
| `guestImpaired`, `ec2SystemImpaired` | System impairment permits bounded native observation. A guest reboot requires independent guest impairment evidence, healthy system/EBS/AZ, clear maintenance and a quiescent host that proves its boot ID and mount. |
| `instanceStoppedByRequest`, `instanceStoppedUnexpectedly`, `instanceStopped` | Use the exact AWS state reason when available. A stopped instance requires review. |
| `instanceTerminating`, `instanceTerminated` | Wait for the transition or escalate. Two agreeing EC2 reads support evaluation of a terminated source. Isolation and a recovery point remain blockers. |
| `storageImpaired` | An attached EBS check is impaired. Investigate storage and verify the recovery point with Storage & TLS. |
| `possibleAvailabilityZoneImpact` | The exact AZ is impaired or unavailable and the writer has a failing EC2 system or guest check. Investigate the AZ before considering recovery in another zone. |
| `connectivity`, `ssmUnavailable`, `credentials`, `tls` | Investigate the observed path, agent connectivity, login or certificate failure. A missing or timed-out read remains unknown unless positive evidence supports a more specific classification. |
| `kmsDependency` | The private SQL observer and ECS database readiness succeed. The separate ECS KMS readiness fails. Investigate KMS. |
| `protectedOperation` | A live lease or unreconciled effect protects restore and maintenance operations. A near-term EC2 maintenance event, an active or inhibited backup, or an unreconciled backup outcome also pauses intervention. |
| `contradictory`, `unknown` | Conflicting evidence or missing confirmation blocks any recovery recommendation. |

## Completion and unresolved incidents

The output schema is `sql-incident-diagnosis.v2`. It includes the incident ID,
writer identity, generation, authority version, attempt, assessment time,
classification, strategy, disposition, blockers and the normalized evidence.
The `mutationAuthorized` field is always false. A recommendation is an
input to the next owner's safety and authorization checks.

The workflow deduplicates across deliveries by `incidentId`. It uses
at most three assessment attempts and keeps the event immutable across them.
A `retry` result includes a 30-second or 60-second delay and the absolute
`retryUntil` deadline. A pending AWS response does not extend that deadline.
A `resolved` result closes the incident. A `recommended` result selects the
[service gateway](sql-service-recovery.md) or the [existing-instance path](sql-instance-recovery.md).
The workflow journals terminal escalation and attempts
one publication through the existing operator SNS channel per incident.
Rejected initial deliveries are observable in execution history. An admitted
event that becomes stale due to a change of authority is journaled as
`rejected`. An assessment that runs out of time, or a Lambda task that cannot
return a result within the retry budget, can yield `incomplete` for review.

The detector retains one open incident for a writer and authority version.
A coherent healthy observation rearms it. A new writer or authority version
starts a fresh observation cycle. An unresolved outage does not start a new
execution every minute. Persistent uncertainty can open an investigation
after at least three consecutive observations. An unavailable writer registry
leaves an incomplete detector observation in the logs because scope cannot
be verified.

## Local checks

Run the detector's locked .NET tests and exercise the host observation with
offline systemd and metadata doubles.

```sh
dotnet restore operations/sql-recovery/SqlIncidentDetector.Tests --locked-mode
dotnet test operations/sql-recovery/SqlIncidentDetector.Tests --no-restore
python -I -B -m unittest discover -s operations/sql-recovery -p 'test_*.py'
```
