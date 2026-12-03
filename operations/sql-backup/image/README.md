# Clean SQL Server image and host bootstrap

This recipe produces a private Ubuntu 22.04 amd64 AMI for the DEV launch
template. Build it from an operator shell with Packer. The builder is a
temporary `t3.medium` with an encrypted 30 GiB gp3 root and a temporary SSH
security group limited to the operator's IPv4 /32. It uses an existing public
subnet with an Internet Gateway. It needs no application volume, instance
profile, GitHub Actions, or persistent image-building service. The normal
SQL host launches in the private subnet with its existing SSM instance profile.

## Freeze build inputs

Use a clean checkout and record its full Git commit. Fix the Canonical Jammy
base AMI ID in the build region, the SQL Server 2022 CU, and the ODBC driver
and tools versions. On an isolated Ubuntu machine with the same base and its
original package set, configure the signed Ubuntu and Microsoft package
repositories and collect the binary package closure. This resolution is done
once per image update. Keep the resulting archive bytes for repeat builds.
[Microsoft Ubuntu installation guidance](https://learn.microsoft.com/en-us/sql/linux/install-upgrade/quickstart-install-connect-ubuntu)

```sh
# Run from the checkout on the matching Jammy resolver. Set the reviewed
# BASE_AMI, SQL_VERSION, DRIVER_VERSION and TOOLS_VERSION before proceeding.
image=operations/sql-backup/image
inputs="$(mktemp -d)"
cache="$(mktemp -d)"
chmod 0755 "$cache"
sudo apt-get update
sudo apt-get -o "Dir::Cache::archives=$cache/" --download-only --no-install-recommends install \
  "mssql-server=$SQL_VERSION" "msodbcsql18=$DRIVER_VERSION" "mssql-tools18=$TOOLS_VERSION" \
  xfsprogs nvme-cli util-linux python3 openssl ca-certificates libicu70 \
  libgssapi-krb5-2 libssl3 libgcc-s1 libstdc++6 zlib1g awscli
cp "$cache/"*.deb "$inputs/"
```

Use the existing [reviewed component format](../local_release.py) and
[package builder](../package.py) to produce `$inputs/sql-backup.tar`. The
Linux x64 self-contained publish uses the repository SDK and runtime
`10.0.13`. The binary's `build-info` must contain the source commit. Create
its local component manifest from that output, then use the manifest hash and
source commit when building the package. For a publish from scratch, use an
isolated publish tree, review its Linux RID dependency lock and reuse that
lock for subsequent publishes.

```sh
commit="$(git rev-parse HEAD)"
project=operations/sql-backup/SqlBackup/SqlBackup.csproj
publish="$(mktemp -d)"
metadata="$(mktemp -d)"
dotnet publish "$project" -c Release -r linux-x64 --self-contained true \
  -p:RuntimeFrameworkVersion=10.0.13 -p:SourceRevisionId="$commit" \
  -p:RestorePackagesWithLockFile=true -p:NuGetLockFilePath="$metadata/linux.lock.json" \
  -o "$publish"
"$publish/SqlBackup" build-info > "$metadata/identity.json"
python3 operations/sql-backup/local_release.py create --directory "$publish" \
  --commit "$commit" --identity "$metadata/identity.json"
component_sha="$(sha256sum "$publish/local-component-manifest.json" | cut -d' ' -f1)"
python3 operations/sql-backup/package.py build --publish-dir "$publish" \
  --out "$inputs/sql-backup.tar" --source-commit "$commit" \
  --component-manifest-sha256 "$component_sha" --component-source-commit "$commit"
ssm_version="$(snap list amazon-ssm-agent | awk 'NR == 2 {print $2}')"
lock_sha="$(python3 -I -B "$image/lock_inputs.py" seal "$inputs" \
  --base-ami "$BASE_AMI" --source-commit "$commit" --ssm-agent "$ssm_version")"
```

Keep the input directory, `lock_sha`, source commit and reviewed Linux
dependency lock together. The input directory accepts only the Debian files,
SQL tar, `versions.json`, and `SHA256SUMS`. The lock pins required packages
already in the base, all added Debian packages and the preinstalled SSM snap.
Use SSM Agent 3.3.2746.0 or later for literal environment-variable parameter
handling. [SSM Agent requirements](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-troubleshooting.html)

The bake installs from this local closure with APT downloads
disabled, verifies installed versions and the compiled binary's identity,
and disables unattended upgrades. Update by sealing and qualifying a new
image when a dependency changes. The pins reproduce the inputs, while each
AWS build produces its own AMI and snapshot IDs.

## Build and bind the image

Use Packer 1.14.3 with Amazon plugin 1.8.3 and short-lived operator credentials
limited to the image build actions. Use the recipe from the recorded checkout.
Set an explicit region, public builder subnet, operator IPv4 /32 and unique
image name. These commands are for the authorized image build only.
[Packer Amazon EBS builder](https://developer.hashicorp.com/packer/integrations/hashicorp/amazon/latest/components/builder/ebs)

```sh
template=operations/sql-backup/image/sql-ubuntu.pkr.json
packer init "$template"
packer build -var "region=$AWS_REGION" -var "subnet_id=$BUILDER_SUBNET" \
  -var "operator_cidr=$OPERATOR_CIDR" -var "source_ami=$BASE_AMI" \
  -var "ami_name=$AMI_NAME" -var "inputs_dir=$inputs" \
  -var "lock_sha256=$lock_sha" "$template"
```

The bake installs Express-capable SQL binaries without initializing SQL.
It masks the engine, preloads the verified recovery and backup binaries, and
renders disabled backup units with CA-only validation. It removes builder
SSH authorization and host keys, SSM state, cloud-init state and machine ID.
The image has no application or system database files, application settings,
passwords, TLS key or certificate, AWS profile, or data disk. Release
qualification must inspect a first boot and confirm the builder cleanup and
its image/snapshot inventory. Keep the AMI and its encrypted root snapshot
while admitted for launch, and retire both when no binding uses the image.
Temporary EC2 compute, public IPv4 and EBS are the build costs. The AMI root
snapshot is the ongoing storage cost.

Publish the package SHA-256 with the AMI ID and the selected CU in the
coordinator's deployment binding. Terraform consumes the qualified AMI ID
through the existing launch template input. A running host obtains its EC2
identity from IMDSv2. Its instance role needs the existing SSM permissions;
the S3 route additionally uses the instance role's versioned object reads and
KMS decrypt already required by the native restore.

## Coordinator handoff

The SSM document invokes the same root entry point for all four sources.
Write the approved binding and, for recovery, public SQL backup configuration
to root-owned regular files (mode `0600` or `0644`) in a root-controlled
directory. The transport supplies a deadline as Unix seconds, up to 30
minutes from now. Only reissue within the authorized attempt. The coordinator
chooses the source, verifies fencing, admits the command, owns the deadline
and interprets the receipt. The [Same-AZ adapter](../recovery/SAME-AZ.md)
owns the technical launch and attachment for the original-volume path.
The host binds these values on first use
and compares the EC2 and image IDs, account and region against IMDSv2.

Binding schema version 1 requires these exact fields.

| Field | Value |
| --- | --- |
| `schemaVersion` | `1` |
| `attemptId`, `accountId`, `region`, `instanceId`, `imageId`, `volumeId` | Authorized identities, with `region=us-east-1` |
| `packageSha256`, `configSha256`, `caDerSha256` | Baked package hash, exact public config bytes, and fingerprint of the admitted public CA in DER |
| `source` | Exact source object below |

| `source.kind` | Additional fields | Database operation |
| --- | --- | --- |
| `EMPTY_DATABASE` | `operationId`, `createResult` | Create an empty `demodb` on a new volume |
| `ORIGINAL_VOLUME` | None | Attach the authorized original volume's MDF/LDF/NDF |
| `EBS_SNAPSHOT` | None | Attach files from the authorized snapshot volume |
| `S3_BACKUP` | `operationId`, `createResult`, `manifestKey`, `manifestVersion` | Restore the exact S3 manifest and backup object versions to a new volume |

The `createResult` [uses the storage receipt schema](../SQL-STORAGE.md#host-operations).
Original and snapshot provenance stay in the coordinator's authorization.

| Coordinator operation | Host invocation and outcome |
| --- | --- |
| `prepare_sql_instance` | Verify the EC2/AMI binding, SSM Online, and the baked `/opt/terragrunt-demo/sql-backup/image-receipt.json`. SQL is masked. |
| `prepare_recovery_volume` | `/usr/bin/python3 -I -B /opt/terragrunt-demo/sql-backup/bootstrap.py prepare-storage --binding <file> --deadline-unix <epoch>`. Wait for the expected EBS serial and use the XFS identity, format and mount checks. Return `VOLUME_MOUNTED`. |
| `provision_sql_tls` | The [TLS operation](../tls/README.md) generates a host-local CSR, issues the leaf, and installs the validated pair under `/etc/terragrunt-demo/sql-tls/current`. The leaf has the single DNS SAN `sql.demo.internal`. |
| `recover_database` | Use `bootstrap.py recover-database --binding <file> --deadline-unix <epoch> --config <file> --probe-secret <file>`. Verify storage, pinned CA and leaf/key, initialize local Express, require an authenticated encrypted query with the exact CU, and run the chosen database operation. Return `SQL_DATABASE_VERIFIED` after file-layout and CHECKDB verification and successful login with the authorized probe credential version. |
| `apply_sql_schema` | For `EMPTY_DATABASE` only, `bootstrap.py apply-schema --binding <file> --deadline-unix <epoch>`. Apply the pinned [EF script](../demodb-schema.sql) and a disabled `recovery_app` principal to the host's own new database. Return `SQL_SCHEMA_APPLIED`. |
| `activate_sql_runtime` | `bootstrap.py activate-runtime --binding <file> --deadline-unix <epoch>`. Read the exact runtime secret version, enable only `recovery_app` and pass the API's admission query. Return `SQL_RUNTIME_ACTIVATED`. See [first writer and runtime activation](../recovery/FIRST-WRITER-AND-ACTIVATION.md). |
| `start_sql_backups` | On the confirmed writer, `bootstrap.py start-backups --binding <file> --deadline-unix <epoch>` with the [writer lineage](../recovery/S3-BACKUP.md#producer-start). Create the backup logins, write the lineage and private credentials, enable the timer and report the first run. |

The schema and runtime bindings repeat the recovery binding's identity fields
with `operation` and `generation`. The schema binding adds `schemaSha256`;
the runtime binding adds `runtimeSecret` (`secretArn`, `versionId`), never a
value. The host journals schema state in `schema.json` and runtime state in
`runtime.json`. A repeat only verifies.

The setup command receives a generated local administrator password through
its environment. The private credential and journals remain root-owned on
the encrypted root and are never returned to SSM. The public result includes
attempt, instance, volume and source. Success results also carry `timings`:
the host's UTC start, whether the command executed, verified or reconciled its
mutation, and monotonic step durations. See the
[technical timeline](../recovery/TIMELINE.md). SQL system databases stay on the root.
Staging and restore downloads use the dedicated private paths under
`/var/opt/mssql/backup`; the SQL service can read the downloaded backup.
The approved schema and the disabled runtime principal belong to
`apply-schema`, the runtime login to `activate-runtime`, and backup
credentials and the timer to `start-backups`. Writer promotion stays with
the coordinator.

The host serializes calls and persists intent before engine initialization
or database mutation. A repeat with the same binding rechecks the mount
and strict SQL readiness, and verifies a completed database without repeating
the SQL mutation. For interrupted create or attach, it requires positive
catalog and CHECKDB evidence before returning success. An interrupted S3
restore without a local success receipt returns `UNKNOWN`; layout alone
cannot prove which backup was applied. Keep that candidate isolated until
its outcome is settled. A restore rejected before SQL `RESTORE` runs (manifest,
content, read, `VERIFYONLY`, space or existing target) returns a settled
`FAILED` code and is never retried on that candidate. A temporary availability deadline returns
`RETRYABLE`; an identity, permission or trust failure blocks execution. If
interrupted first-time engine setup left no working instance, the coordinator
may retire the isolated root after reconciling the command outcome.

## Qualification

Qualify the paired image and package on AWS before any writer promotion.
Check first-boot SSM/IMDSv2, clean instance identity and disk state, and
record the installed CU, driver, tools and agent versions. With package
repositories unreachable validate all four paths, strict TLS, absence of
a data volume, reboot, interruption around engine setup and restore, SQL
and storage timings, role-scoped S3/KMS, and builder/AMI snapshot cleanup.
