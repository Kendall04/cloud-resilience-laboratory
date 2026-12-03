# DEV SQL TLS with an AWS KMS root

The [Security root](../../../terraform/infra/security/sql-tls.tf) defines a
DEV RSA 3072 SIGN_VERIFY key, a private issuer Lambda, its restricted role
and the fixed [SSM command](../../../terraform/infra/security/sql-tls.ssm.json).
The issuer uses the existing writer DynamoDB table, an existing versioned
S3 bucket and the existing SQL EC2 profile. Secret values stay outside
Terraform. This procedure prepares new DEV only.

## Publish the public root

1. During initial provisioning, supply the exact same-account role ARN in
   `sql_tls_root_publisher_arn`. The publisher needs versioning read and
   conditional put/read for one object in `sql-trust/dev/` in the approved
   bucket. Allow SSE-S3 for this public object and keep the prefix outside
   SQL backup expiration. The key policy
   limits signing to the issuer and temporary publisher and fixes the
   signing algorithm.
2. Use the reviewed dependencies in [requirements.txt](requirements.txt)
   and a Boto3 release with S3 `PutObject.IfNoneMatch` support on the publisher host.
   Run the publisher with an approved UTC start time, version name, key
   ARN and object address. The start and version are fixed release inputs.
   The default validity is five calendar years.

```sh
python operations/sql-backup/tls/publish_ca.py \
  --key-arn "$SQL_CA_KEY_ARN" --account "$AWS_ACCOUNT_ID" \
  --bucket "$TRUST_BUCKET" --object-key "sql-trust/dev/$TRUST_VERSION.json" \
  --version "$TRUST_VERSION" --not-before "$TRUST_NOT_BEFORE_UTC" \
  --manifest-output "$RELEASE_DIR/sql-trust.json"
```

The same inputs reproduce the certificate and manifest byte for byte.
The publisher validates the RSA public key and self-signature, then uses
S3 conditional creation and compares the exact bytes and object version
on readback. Record `objectVersion`, `manifestSha256` and `caDerSha256`
in the admitted deployment binding. The output manifest is public; an
authenticated deployment binding pins its digest. Revoke the publisher's
temporary signing access before enabling the issuer.

AWS KMS retains the non-exportable private key. ASN1Crypto encodes X.509,
cryptography verifies CSRs and signatures, and KMS signs the SHA-256 digest
of the TBS with `RSASSA_PKCS1_V1_5_SHA_256`. [KMS Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html)

## Build and bind the issuer

Build the archive off the incident path. For Lambda Linux x86-64,
resolve only version-pinned binary wheels. Keep the wheel inventory and
hashes with the reviewed ZIP. The archive builder normalizes timestamps
and sorts entries.

```sh
python -m pip install --only-binary=:all: --platform manylinux_2_28_x86_64 \
  --platform manylinux2014_x86_64 --implementation cp --python-version 3.13 \
  --target "$RELEASE_DIR/issuer-deps" -r operations/sql-backup/tls/requirements.txt
python operations/sql-backup/tls/package_issuer.py \
  "$RELEASE_DIR/issuer-deps" "$RELEASE_DIR/sql-issuer.zip"
```

Supply the ZIP path and printed SHA-256, manifest bucket/key/version/hash,
and the writer table ARN in `sql_tls_issuer`. The ARN returned by Terraform
is version-qualified. Pin it and the TLS SSM document name, numeric version
and SHA-256 from `dev_sql_tls`. Set `sql_tls_probe_secret_arn` to the ARN of
the coordinator's existing `demo/dev/db/sql-health-probe` secret. The
gateway must use its authorized VersionId. The IAM role for the EC2 receives
only GetSecretValue on that secret; it cannot sign. The issuer can read SSM
command evidence and the pinned manifest, read writer/authorization and
issuance items, and conditionally write only issuance items. Grant the
replacement gateway TLS-document SendCommand, version-qualified Lambda
invoke and read-only access to issuance receipts. Keep write access to
`sql-tls-auth#*` with the trusted coordinator admission runtime.
CloudWatch keeps the issuer's log events for
`sql_tls_issuer_log_retention_days` (14 by default).

## Coordinator handoff

`provision_sql_tls` uses the launch and mount receipts of its attempt, with
mode `RECOVER` for a candidate or `INITIALIZE` for the
[first writer](../recovery/FIRST-WRITER-AND-ACTIVATION.md). `renew_sql_tls` uses `MAINTENANCE` with candidateGeneration
equal to activeGeneration and the authoritative writer's instance and
volume IDs. Both use input `{instanceId,volumeId}` on the existing
START/POLL envelope. Bind `TlsPlan` and use `TlsTransport` with the existing
DynamoDB table. Both operations follow the same three separate effects.

| Effect | Evidence and next authorization |
| --- | --- |
| `prepare-sql-csr` | Host checks IMDSv2 identity, mounted EBS, bake and provisioning binding. It generates one local RSA 2048 private key and CSR for the exact request. `TLS_CSR_VERIFIED` pins the command ID and CSR digest. |
| `issue-sql-certificate` | Lambda obtains the CSR from the exact SSM invocation and rechecks writer authorization immediately before signing. `TLS_CERTIFICATE_ISSUED` binds the public leaf hash and issuer receipt. |
| `install-sql-certificate` | The host verifies the key, single DNS SAN, issuer, certificate profile, dates and root pin, then installs or renews. Return `TLS_INSTALLED`, `TLS_RENEWED` or a confirmed `TLS_ROLLED_BACK`. |

Create the immutable authorization projection at
`sql-tls-auth#sha256(authorizationRef)` in the same table. Use
`schema_version.N=1` and `authorization.S` as a JSON object with
`schemaVersion`, `authorizationRef`, `executionId`, `leaseEpoch`,
`activeGeneration`, `operation`, `requestSha256`, `documentName`,
`documentVersion` and `scope`. Derive `scope` with
[`scope_for`](../recovery/tls_steps.py) from the admitted request and
the instance's provisioning ID. The issuer reads the existing v2 writer
lease and pending effect. The pending target and request digest must match
the exact issue call. For first commissioning, the issuer also supports
an explicit `INITIALIZE` authorization under the coordinator's reserved
empty-writer path with `initialReservation=true`, generation 1 and no
writer row. Wiring that initial reservation remains with the coordinator.

The issuer saves the serial and times in the exact TBS bytes before calling
KMS. A repeated authorized issue can sign only the same saved TBS.
A lost response after persistence is reconciled by a strongly consistent
read of the issuance receipt. The authority's dispatch ID is the hash suffix
of the `sql-tls-issue#` receipt key. An incomplete TBS remains pending until the
coordinator reconciles the effect and allows replay of that exact issuance.
SSM delivery uncertainty never grants a new dispatch by itself.

The host stores the private key under the encrypted root, with a
`mssql`-owned private directory and key mode 0600. It publishes only the CSR
and hashes. An atomic pointer switches the validated CA, leaf and key together.
The previous pair is retained for rollback; it must still be valid and
belong to the same host. A renewal requires an authorized maintenance window
and the existing backup inhibition plus job lock. The host accepts a
renewal only when a fresh SqlClient query verifies the CA and hostname
and a second local-only query confirms the exact loaded leaf. Applications
and the detector use only the CA manifest. If activation fails, the host switches back and verifies the
previous pair and returns its active certificate hash. Ambiguous rollback stays
unsettled. The coordinator controls backup resumption and scheduling. The default
due threshold is 30 days. A check before that threshold returns
`TLS_RENEWAL_NOT_DUE` without calling the issuer or restarting SQL.

After database attach, supply the exact probe `secretArn` and `versionId`.
The EC2 reads that version under its own role and reconciles the read-only
`sql_health_probe` login and database user. The SQL batch and password
stay on the instance. The deployment renderer and ECS entrypoint both require
one DEV CA anchor from this publication and reject transition fields, as the
[trust guide](../../../demo-api/deploy/sql-trust/README.md) describes.

## Driver compatibility and qualification

`Encrypt=Strict` starts a TDS 8 connection with TLS before TDS negotiation.
In the local SQL Server 2022 Express Linux trial, the listener closed that
connection before returning a certificate. The ODBC command
`-N -F sql.demo.internal` succeeded against the same signed certificate.
Microsoft documents Linux `network.forcestrict` from SQL Server 2025. Driver
capability alone does not establish TDS 8 support on the selected engine. [Linux TLS settings](https://learn.microsoft.com/sql/linux/sql-server-linux-configure-mssql-conf#specify-tls-settings)

For the SQL Server 2022 Linux binding the native host, ECS and the SQL incident
detector use `Encrypt=Mandatory;TrustServerCertificate=False` with
`HostNameInCertificate=sql.demo.internal` and server-enforced TLS 1.2. Keep
TDS 8 admission gated on a successfully qualified engine and driver.
[SqlClient encryption and certificate validation](https://learn.microsoft.com/en-us/sql/connect/ado-net/encryption-and-certificate-validation)

Qualify real IAM, KMS, SSM and S3 publication, instance boot, health-probe
version access, driver versions and SQL networking from ECS. Run renewal
with an inhibited backup, a restart and a forced rollback before turning
on maintenance. Measure connection recovery and verify that the coordinator
keeps writer authority. The producer resumes after the host's own strict
check of the renewed certificate; ECS connectivity is not rechecked by the
maintenance, so measure ECS reconnection explicitly.
The KMS key costs about USD 1/month. Sign and GetPublicKey operations,
short Lambda calls and small DynamoDB, S3 and log records are usage-based
and contribute little at laboratory issuance frequency. [KMS pricing](https://aws.amazon.com/kms/pricing/)
