# First writer and runtime activation

The [technical adapter](recovery_adapter.py) builds the first writer of an
empty lab and enables the runtime login of a host that the coordinator has
reserved. Both use the existing START/POLL envelope, DynamoReceipts, the
[SSM document](sql-recovery-volume.ssm.json) and the [bootstrap](../image/README.md).
The coordinator still owns registration, promotion, fencing, routing, DNS, ECS
and the decision to commission or promote.

| Mode | Generations | Operations |
| --- | --- | --- |
| `INITIALIZE` | 0 to 1 | `prepare_sql_instance`, `prepare_recovery_volume`, `provision_sql_tls`, `recover_database`, `apply_sql_schema` |
| `RECOVER` | N to N+1 | `prepare_sql_instance`, `prepare_recovery_volume`, `provision_sql_tls`, `recover_database`, `activate_sql_runtime` |
| `MAINTENANCE` | N, equal | `renew_sql_tls`, `start_sql_backups`, `pause_sql_backups`, `resume_sql_backups`, `activate_sql_runtime` |

## First writer from a blank volume

Admission carries `initialization` with A's `source_ref` and `decision_ref`
and no origin, fence, snapshot, backup or producer. The source is
`{"kind":"EMPTY_DATABASE","sourceRef":<source_ref>}`. One attempt uses the
same lease epoch, binding, execution and generations for every operation,
because each operation requires the earlier receipts of that attempt.

| Operation | Effects and evidence |
| --- | --- |
| `prepare_sql_instance` | Launch from the binding's template with `launch_token(request, admission)`. The permit target holds `initializationRef` instead of source fields. |
| `prepare_recovery_volume` | `create-empty-volume` creates a blank encrypted gp3 of `data_volume_size_gib` with the data key, tagged with `SqlInitialVolume=EMPTY_DATABASE`, the token and the candidate. Then `attach-empty-volume` and `mount-empty-volume`, which formats only that create result. The `recoveryPoint` names A's source and decision. |
| `provision_sql_tls` | Mode `INITIALIZE` uses this attempt's launch and mount receipts. The issuer requires A's initial reservation and an empty writer table. |
| `recover_database` | `initialize-database` creates `demodb` and refuses an existing database, file or non-empty directory. CHECKDB and the probe login follow. |
| `apply_sql_schema` | One effect, `apply-sql-schema`. The host applies the [approved EF script](../demodb-schema.sql) and creates `recovery_app` disabled with a discarded password, its user and its grants. Success is `SQL_SCHEMA_APPLIED`. |

The approved script is EF's idempotent script for the two API migrations. The
demo-api `ApprovedSchemaScriptTests` keep it identical, and the host refuses a
file whose SHA-256 differs from its pin. The host applies it only to the
database that its own `EMPTY_DATABASE` journal created, and only while that
database holds no user objects or application logins. Otherwise it returns
`SCHEMA_TARGET_NOT_EMPTY` and changes nothing. An interrupted application is
never repeated. Complete evidence settles it; anything else stays `UNKNOWN`,
and A starts a new attempt on a new instance and volume.

A then registers generation 1 and activates the runtime with `MAINTENANCE`.
It attaches the service group, creates the DNS record and starts backups with
`start_sql_backups`. The backup producer stays disabled until then.

## Runtime activation

`activate_sql_runtime` takes input `{instanceId, volumeId}` and
`activation`, which holds A's `evidence_ref` and the exact
`runtime_secret` (`secretArn`, `versionId`) of
`demo/dev/db/sql-app-password`. A selects the version that its connection
secret was built from. Activation is the only operation that admits
`activation`.

- `RECOVER` activates a candidate before A commits its generation. Admission
  repeats the candidate's deployment, origin and recovery point and adds A's
  `fence`. The adapter requires the same attempt's instance, mount, TLS and
  database receipts, and checks that the candidate is still isolated with its
  data attached.
- `MAINTENANCE` activates the registered writer, as the first writer does after
  `register_initial`. Admission names A's writer as origin, with no fence,
  snapshot or backup.

The single effect `activate-sql-runtime` has the same name as A's promotion
step. The host reads that secret version with its instance role, which
already has that read grant. It then requires:

- the two migrations and the approved `DemoTexts` columns;
- a runtime user with only CONNECT, SELECT and INSERT on `DemoTexts`, and SELECT
  on `__EFMigrationsHistory`;
- no roles, ownership or server permissions;
- a migrator login that is absent or disabled;
- no application sessions and a writable database.

One transaction creates or updates `recovery_app` with the password and remaps
the user. It rechecks the grants and only then enables the login. The host
then runs the API's own admission query and history read over a new
strict-TLS runtime connection. The host never enables a migrator, grants
permissions, starts backups or changes the network.

| Result | Meaning |
| --- | --- |
| `SUCCEEDED` / `SQL_RUNTIME_ACTIVATED` | `runtimeLogin`, `runtimeSecret`, `migratorLogin`, `migrations`, `activatedAt`, `generation`, `activationRef`, `commandId` and SSM times. A candidate also has `fenceRef`, `databaseEvidenceSha256` and `certificateSha256`. |
| `FAILED` | Settled before any SQL change: `RUNTIME_SECRET_UNAVAILABLE`, `RUNTIME_SECRET_INVALID`, `RUNTIME_PRINCIPAL_NOT_MINIMAL`, `MIGRATOR_LOGIN_ENABLED`, `APPROVED_SCHEMA_REQUIRED`, `APPLICATION_SESSIONS_ACTIVE` or `DATABASE_NOT_WRITABLE`. |
| `UNKNOWN` | Any other host outcome. The candidate stays isolated until A reconciles it. |

The host journals `runtime.json` before the transaction. A repeat with the
same secret version and generation only verifies the login, grants and
admission query. After an interruption, readback settles a committed
transaction. If the transaction left nothing behind, the same authorized
effect completes once. Any other state stays `UNKNOWN`. A recorded receipt is
returned by POLL or a repeated START without another AWS call. A lost
SendCommand acknowledgement is found by its comment.

## Backup pause and resume

Certificate renewal restarts SQL Server, so the coordinator pauses the
producer of the confirmed writer first and resumes it afterwards. Both
[operations](producer_steps.py) are one SSM command on the same document with
the writer's lineage, and the host settles each request once.

| Operation | Host behaviour | Receipt |
| --- | --- | --- |
| `pause_sql_backups` | Stops `sql-backup.timer`, inhibits the producer and waits, within the deadline, for a running job to finish without killing it. | `BACKUPS_PAUSED` with the last job outcome, or a `FAILED` receipt `BACKUP_JOB_ACTIVE` with the producer still inhibited. Anything else stays `UNKNOWN`. |
| `resume_sql_backups` | Lifts the inhibition, then starts the timer again. | `BACKUPS_RESUMED` with the producer `ENABLED`. |

A `BACKUP_JOB_ACTIVE` pause is settled, not uncertain: the coordinator skips
the renewal and resumes the producer. The host observation reports a resumed
producer from its previous remote outcome, never as a new failure.

## Private DNS

The [Data root](../../../terraform/modules/target/dev/data/ordinary-main.tf)
declares the private zone `demo.internal`. It is associated with the single VPC
of the approved SQL subnets. Its `sql_endpoint` output publishes
`hosted_zone_id`, `hosted_zone_arn`, `zone_name`, `vpc_id`, `record_name` and
`record_type`. Terraform creates no record. A alone creates and changes the
`sql.demo.internal` A record. Route 53 refuses to delete a zone that still
holds that record, so retire the record first.

## Coordinator dependencies

- Pin the new SSM document hash. Existing actions keep their parameters, and
  the two new actions pass the binding only. Export `runtime_steps.py` with the
  adapter sources. Recompute effect parameters with
  `runtime_steps.command_input`, `launch_token`, `launch_target` and the
  existing volume and command functions.
- The `initializeWriter` reservation supplies the attempt for `INITIALIZE`.
  The initial TLS operation needs no separate mount evidence: it reads the
  attempt's own receipts.
- Initialization needs `ec2:CreateVolume` without a parent snapshot and with
  the request tag `SqlInitialVolume`, plus launch and attach under the existing
  tag conditions. Activation needs only the existing SendCommand on this
  document. No new instance-role permission is needed.
- Wire the issuer's initial reservation for `INITIALIZE`. Create the first
  `sql.demo.internal` record with a single CREATE change.

## Qualification

Adapter and host suites cover the INITIALIZE chain, single dispatch, typed and
unknown outcomes, lost acknowledgements, repeat verification and interrupted
host runs. A local lab on 2026-11-28 ran SQL Express 16.0.4305.5 with strict TLS
and the real bootstrap methods. It applied the schema, activated a new and a
restored database, and confirmed that a rejected batch rolls back its login and
remap. The local API image admitted both runtime logins. AWS qualification
must still prove IAM, the issuer reservation, Route 53 and ECS reconnection.
