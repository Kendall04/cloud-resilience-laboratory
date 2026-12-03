# SQL incident detection

The DEV detector is one Lambda in two existing private subnets, invoked by a
scheduled EventBridge rule. It targets the writer recorded in DynamoDB and uses
the recorded instance ID, AZ, provisioning ID and both EBS IDs to check the EC2 identity before
contacting its private IP. The normal schedule is one check per minute with
two consecutive failures required. The interval and threshold are configurable.
This component publishes an incident for diagnosis. Its runtime permissions
cover observation, detector state, logs and event publication.

## Signals and admission

| Signal | Evidence |
| --- | --- |
| Private SQL | A fresh SqlClient connection to TCP 1433 uses `Encrypt=Mandatory`, `TrustServerCertificate=False` and `HostNameInCertificate=sql.demo.internal`. The server enforces TLS 1.2. The dedicated login runs `SELECT CAST(1 AS int)` in the configured database. An explicit refusal, an identifiable TLS handshake rejection, or an invalid response counts as an observed failure. Timeouts, login/configuration failures, and unclassified exceptions are unknown. |
| EC2 | The latest complete, recent datapoints for the native system, instance and attached EBS status checks. The exact EC2 instance can also be observed explicitly stopped, shutting down or terminated. A missing, old, partial, unauthorized or invalid result is unknown. Re-reading a failed datapoint cannot satisfy a second failure. |
| ECS readiness | The existing private ALB can supply the database and KMS statuses from `/ready`. These two statuses are supplemental. Their values cannot open an incident. Missing, malformed or unreachable readiness is unknown. |

A successful SQL query with an EC2 failure is contradictory and blocks
confirmation of a failure. With SQL unknown, distinct consecutive EC2 failure samples can
open an incident. A confirmed SQL failure is evidence of the probe's access
path, with the underlying cause left to diagnosis. An unknown observation,
a successful check, a missed slot, and a change in writer identity, generation
or authority version break the current failure streak. Persistent unknown or
contradictory observations can start an investigation after the greater of
three checks or the configured failure threshold. A successful coherent check
rearms detection for the next incident.

An empty writer registry means commissioning is pending. An active lease or
unreconciled effect pauses checks. Old, future and duplicate schedule slots
are rejected or used only to finish an outstanding publication. State is
stored under `sql-primary-detector` in the existing table. A DynamoDB
transaction checks the authority revision before writing that second item.
The function rechecks the writer and authority before publishing.

## Event for the coordinator

The default EventBridge bus receives `source=demo.sql-recovery` and
`detail-type=SQL Writer Incident`. The detail uses `schema=sql-writer-incident.v2`.
The detector persists a single incident before publication. A failed or uncertain
publication is retried on an eligible check with current confirming evidence.
A duplicate may reach EventBridge if its acknowledgement is lost. The stable
`incidentId` identifies that incident across attempts.

| Detail field | Meaning |
| --- | --- |
| `account`, `region`, `environment` | Exact scope for admission. |
| `incidentId` | Stable SHA-256 identifier for this incident. |
| `writer`, `writerGeneration`, `authorityVersion` | EC2 instance ID, AZ, provisioning ID, root EBS, persistent data EBS and the two authority counters. |
| `firstObservedAt`, `detectedAt`, `scheduledAt`, `lastObservedAt` | UTC timestamps for the first evidence in the reported streak, incident opening, originating schedule slot and newest supporting observation. The envelope time reflects the last observation. |
| `kind`, `trigger`, `consecutiveObservations`, `signals` | `confirmedFailure` or `persistentUnknown`, the reason the threshold was reached, and the SQL, EC2 and optional ECS evidence. Every signal includes an outcome, a fixed reason code and an observation time when available. |

The [Step Functions coordinator](sql-incident-coordinator.md) deduplicates by `incidentId`, admits only
a fresh `lastObservedAt` and re-reads the current registry before diagnosis.
An event may be delivered after the writer changes. The identity and both
authority counters must still match. Logs retain sanitized observations for
14 days. The table holds the current observation state and latest incident.
The [diagnosis contract](sql-incident-diagnosis.md) defines admission and fresh
evidence collection.

## Infrastructure and commissioning

The [Security Terraform root](../terraform/infra/security/sql-incident-detection.tf)
is reached through the existing [Terragrunt wrapper](../terraform/live/security/terragrunt.hcl).
The full DEV root provisions the dedicated probe secret metadata and an
immutable ECR repository. The optional `sql_detector_binding` supplies the
repository digest, existing network IDs, public SQL CA and hostname, database,
and exact secret version. The schedule is disabled by default. The scoped
repository lets this image follow Lambda's lifecycle independently of the API.
An image supports .NET 10 without changing the AWS provider pin.

The commissioning owners supply two private subnets in separate AZs and the
existing SQL security group. The Lambda security group allows TCP 1433 to
that group and HTTPS egress to the regional AWS APIs through existing NAT.
The optional readiness binding adds TCP 8080 to the existing private ALB
security group. The IAM role can read only the dedicated secret version and
the two named table keys, and can write only the detector item. The Lambda
service has the network interface permissions for VPC attachment. The
function code is explicitly denied those actions.

Storage & TLS supplies the approved public CA, DNS identity, a SQL Server
2022 Linux endpoint with server-enforced TLS 1.2, and a dedicated
`sql_health_probe` login with `CONNECT` to the database. The login needs
only the constant query, with no table read/write grants, DDL or migration
role. Publish a Secrets Manager version containing `username` and `password`
through the authorized secret-value channel. Supply only its version ID to
Terraform. Qualify a fresh TLS connection and matching SQL identity before
enabling the schedule. During retirement, disable the schedule and remove
the binding before dismantling the SQL and network layers. Retire the probe
credential and ECR image through their own owners.

At one check per minute, a thirty-day month has about 43,200 invocations.
At 512 MB and one to three billed seconds per invocation, Lambda compute
and requests are roughly USD 0.37–1.09 before free tier. Three native
CloudWatch metric reads per check add about USD 1.30, and one probe secret
plus its reads adds about USD 0.62. The expected total is roughly USD 3–4
per month with small logs, one image, DynamoDB state and infrequent events.
The estimate assumes existing private egress and excludes its baseline cost.
[Lambda pricing](https://aws.amazon.com/lambda/pricing/) ·
[CloudWatch metric reads](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/metrics-classic-getdata.html) ·
[Secrets Manager pricing](https://aws.amazon.com/secrets-manager/pricing/)

## Build and checks

The [image recipe](../operations/sql-recovery/SqlIncidentDetector/Dockerfile)
uses the repository's pinned SDK image. Build in the
`operations/sql-recovery/SqlIncidentDetector` context for `linux/amd64` with
`LAMBDA_BASE_IMAGE` set to an approved digest of
`public.ecr.aws/lambda/dotnet:10`. Build a single-platform image using
`--provenance=false --sbom=false`, publish separately with the authorized
artifact publisher and bind the resulting ECR digest. The entrypoint adds the
public SQL CA to the platform certificate bundle before starting .NET.

From the repository root, run a locked restore and use the repository SDK for
the [offline tests](../operations/sql-recovery/SqlIncidentDetector.Tests/DetectionTests.cs).

```sh
dotnet restore operations/sql-recovery/SqlIncidentDetector.Tests --locked-mode
dotnet test operations/sql-recovery/SqlIncidentDetector.Tests --no-restore
```

The tests use doubles and connect to neither SQL nor AWS.
