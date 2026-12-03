#!/usr/bin/env python3
"""Prepare an isolated SQL Express host using its baked package and an exact source."""

import argparse
import configparser
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import time

# Python -I omits this directory from sys.path. The AMI owns both files.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ec2_credentials import LOGINS, HostPort
from package import CONFIG_KEYS
import sql_storage as storage
import tls_host

PAYLOAD = Path('/opt/terragrunt-demo/sql-backup')
STATE = Path('/var/lib/terragrunt-demo/sql-bootstrap')
BACKUP_CONFIG = Path('/etc/terragrunt-demo/sql-backup/config.json')
BACKUP_WRITER = Path('/etc/terragrunt-demo/sql-backup/writer.json')
BACKUP_CREDENTIALS = Path('/etc/terragrunt-demo/sql-backup/credentials')
BACKUP_DROP_IN = Path('/etc/systemd/system/sql-backup.service.d/credentials.conf')
SQL_HOME = Path('/var/opt/mssql')
TLS = tls_host.TLS_ROOT
TRUST = Path('/usr/local/share/ca-certificates/terragrunt-demo-sql.crt')
UNIT = 'mssql-server.service'
SQLCMD = '/opt/mssql-tools18/bin/sqlcmd'
HOSTNAME = 'sql.demo.internal'
DATABASE = 'demodb'
SOURCES = {'EMPTY_DATABASE': ('new', 'initialize-database'),
           'ORIGINAL_VOLUME': ('original', 'attach-database'),
           'EBS_SNAPSHOT': ('snapshot', 'attach-database'),
           'S3_BACKUP': ('new', 'restore')}
# SqlBackup codes raised before its SQL RESTORE statement. They prove that the
# restore did not run; any other failure leaves the restore result unknown.
RESTORE_REJECTIONS = {
    **dict.fromkeys(('MANIFEST_UNCONFIRMED', 'MANIFEST_REJECTED', 'MANIFEST_SCOPE_DENIED', 'EXACT_VERSION_REQUIRED'),
                    'BACKUP_MANIFEST_REJECTED'),
    **dict.fromkeys(('REMOTE_INTEGRITY_UNCONFIRMED', 'S3_ENCRYPTION_OR_VERSION_REJECTED', 'S3_TRUNCATED_BODY',
                     'S3_BODY_BOUND_EXCEEDED', 'DOWNLOAD_HASH_MISMATCH'), 'BACKUP_CONTENT_REJECTED'),
    # SQL could not open or read the staged copy: nothing is proven about the backup.
    **dict.fromkeys(('S3_OBJECT_READ_FAILED', 'NATIVE_VERIFY_ACCESS_FAILED'), 'BACKUP_READ_FAILED'),
    **dict.fromkeys(('NATIVE_HEADER_REJECTED', 'NATIVE_VERIFYONLY_FAILED'), 'BACKUP_VERIFYONLY_FAILED'),
    'INSUFFICIENT_SPACE': 'RESTORE_SPACE_INSUFFICIENT',
    **dict.fromkeys(('RESTORE_DATABASE_EXISTS', 'SQL_DATA_FILE_ALREADY_EXISTS'), 'RESTORE_TARGET_NOT_EMPTY')}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/nonexistent', 'LC_ALL': 'C',
       'AWS_CONFIG_FILE': '/dev/null', 'AWS_SHARED_CREDENTIALS_FILE': '/dev/null',
       'AWS_EC2_METADATA_V1_DISABLED': 'true', 'DOTNET_CLI_TELEMETRY_OPTOUT': '1'}
BINDING_PATTERNS = {'attemptId': r'[A-Za-z0-9._-]{1,128}', 'accountId': r'[0-9]{12}', 'instanceId': r'i-[0-9a-f]{17}',
                    'imageId': r'ami-[0-9a-f]{17}', 'volumeId': r'vol-[0-9a-f]{17}', 'packageSha256': r'[0-9a-f]{64}',
                    'configSha256': r'[0-9a-f]{64}', 'caDerSha256': r'[0-9a-f]{64}'}
RUNTIME_LOGIN = 'recovery_app'
MIGRATOR_LOGIN = 'recovery_migrator'
MIGRATIONS = ['20251123201248_InitialMigration', '20260305033500_ExpandCipherTextColumn']
# EF's idempotent script for exactly these migrations; demo-api ApprovedSchemaScriptTests keeps them equal.
SCHEMA = PAYLOAD / 'demodb-schema.sql'
SCHEMA_SHA256 = '104c5cedd76fe923684d76f8c411e599c452a8aa3eff78815a082c79dd7811bd'
# Name, type, length, nullable, identity and default of each DemoTexts column after both migrations.
SCHEMA_COLUMNS = 'Id:int:4:0:1:,Text:nvarchar:-1:0:0:,CreatedAt:datetime2:8:0:0:(getutcdate())'
# The runtime keeps CONNECT, SELECT/INSERT on DemoTexts and SELECT on the EF history that /ready reads.
RUNTIME_GRANTS = 4
ALLOWED_GRANT = """(class = 0 AND permission_name = 'CONNECT' AND state = 'G') OR
    (class = 1 AND minor_id = 0 AND state = 'G' AND
     ((major_id = OBJECT_ID(N'dbo.DemoTexts', N'U') AND permission_name IN ('SELECT', 'INSERT')) OR
      (major_id = OBJECT_ID(N'dbo.__EFMigrationsHistory', N'U') AND permission_name = 'SELECT')))"""
# The API's startup admission query (demo-api RuntimeDatabasePermissions.InspectionSql): 24 zeros, then 1, 1.
RUNTIME_INSPECTION = """
SELECT IS_SRVROLEMEMBER('sysadmin'),
  IS_SRVROLEMEMBER('securityadmin'), IS_SRVROLEMEMBER('serveradmin'),
  IS_SRVROLEMEMBER('setupadmin'), IS_SRVROLEMEMBER('processadmin'),
  IS_SRVROLEMEMBER('diskadmin'), IS_SRVROLEMEMBER('dbcreator'),
  IS_SRVROLEMEMBER('bulkadmin'),
  HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER'),
  HAS_PERMS_BY_NAME(NULL, NULL, 'IMPERSONATE ANY LOGIN'),
  HAS_PERMS_BY_NAME(NULL, NULL, 'ALTER ANY LOGIN'),
  HAS_PERMS_BY_NAME(NULL, NULL, 'ALTER ANY SERVER ROLE'),
  IS_MEMBER('db_owner'),
  IS_MEMBER('db_ddladmin'), IS_MEMBER('db_securityadmin'),
  CASE WHEN USER_NAME() IN ('dbo','guest','sys') THEN 1 ELSE 0 END,
  HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'CONTROL'),
  HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'CREATE TABLE'),
  HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER ANY USER'),
  HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER ANY ROLE'),
  HAS_PERMS_BY_NAME('dbo.DemoTexts', 'OBJECT', 'CONTROL'),
  HAS_PERMS_BY_NAME('dbo.DemoTexts', 'OBJECT', 'ALTER'),
  HAS_PERMS_BY_NAME('dbo.DemoTexts', 'OBJECT', 'UPDATE'),
  HAS_PERMS_BY_NAME('dbo.DemoTexts', 'OBJECT', 'DELETE'),
  HAS_PERMS_BY_NAME('dbo.DemoTexts', 'OBJECT', 'SELECT'),
  HAS_PERMS_BY_NAME('dbo.DemoTexts', 'OBJECT', 'INSERT');
"""
FACT_FIELDS = ('objects', 'runtimeLogin', 'migratorLogin', 'runtimeUser', 'serverExtras', 'databaseExtras', 'grants',
               'unexpectedGrants', 'sessions', 'migrations', 'columns', 'primaryKey', 'updateability')
# One read-only row about the application database and its principals. CONCAT_WS never receives NULL here.
FACTS = f"""SET NOCOUNT ON;
DECLARE @user int = DATABASE_PRINCIPAL_ID(N'{RUNTIME_LOGIN}');
DECLARE @migrations nvarchar(1000) = N'';
IF OBJECT_ID(N'dbo.__EFMigrationsHistory', N'U') IS NOT NULL
    EXEC sys.sp_executesql N'SELECT @value = COALESCE(STRING_AGG(MigrationId, N'','') WITHIN GROUP (ORDER BY MigrationId), N'''') FROM dbo.__EFMigrationsHistory;',
        N'@value nvarchar(1000) OUTPUT', @value = @migrations OUTPUT;
SELECT CAST(CONCAT_WS(N'|',
    (SELECT COUNT(*) FROM sys.objects WHERE is_ms_shipped = 0),
    COALESCE((SELECT CASE is_disabled WHEN 1 THEN N'DISABLED' ELSE N'ENABLED' END
              FROM sys.sql_logins WHERE name = N'{RUNTIME_LOGIN}'), N'ABSENT'),
    COALESCE((SELECT CASE is_disabled WHEN 1 THEN N'DISABLED' ELSE N'ENABLED' END
              FROM sys.sql_logins WHERE name = N'{MIGRATOR_LOGIN}'), N'ABSENT'),
    CASE WHEN @user IS NULL THEN N'ABSENT'
         WHEN (SELECT type FROM sys.database_principals WHERE principal_id = @user) <> 'S'
              OR (SELECT authentication_type FROM sys.database_principals WHERE principal_id = @user) <> 1 THEN N'OTHER'
         WHEN (SELECT sid FROM sys.database_principals WHERE principal_id = @user) = SUSER_SID(N'{RUNTIME_LOGIN}')
              THEN N'MAPPED'
         WHEN NOT EXISTS (SELECT 1 FROM sys.server_principals AS s JOIN sys.database_principals AS d ON d.sid = s.sid
                          WHERE d.principal_id = @user) THEN N'ORPHANED'
         ELSE N'OTHER' END,
    (SELECT COUNT(*) FROM sys.server_role_members WHERE member_principal_id = SUSER_ID(N'{RUNTIME_LOGIN}')) +
    (SELECT COUNT(*) FROM sys.server_permissions WHERE grantee_principal_id = SUSER_ID(N'{RUNTIME_LOGIN}')
       AND NOT (permission_name = 'CONNECT SQL' AND state = 'G')),
    (SELECT COUNT(*) FROM sys.database_role_members WHERE member_principal_id = @user) +
    (SELECT COUNT(*) FROM sys.schemas WHERE principal_id = @user) +
    (SELECT COUNT(*) FROM sys.objects WHERE principal_id = @user),
    (SELECT COUNT(*) FROM sys.database_permissions WHERE grantee_principal_id = @user),
    (SELECT COUNT(*) FROM sys.database_permissions WHERE grantee_principal_id = @user AND NOT ({ALLOWED_GRANT})),
    (SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1
       AND login_name IN (N'{RUNTIME_LOGIN}', N'{MIGRATOR_LOGIN}')),
    @migrations,
    COALESCE((SELECT STRING_AGG(CONCAT(c.name, N':', TYPE_NAME(c.user_type_id), N':', c.max_length, N':',
                                       c.is_nullable, N':', c.is_identity, N':', d.definition), N',')
                     WITHIN GROUP (ORDER BY c.column_id)
              FROM sys.columns AS c LEFT JOIN sys.default_constraints AS d ON d.object_id = c.default_object_id
              WHERE c.object_id = OBJECT_ID(N'dbo.DemoTexts', N'U')), N''),
    COALESCE((SELECT name FROM sys.key_constraints
              WHERE parent_object_id = OBJECT_ID(N'dbo.DemoTexts', N'U') AND type = 'PK'), N''),
    CONVERT(nvarchar(60), DATABASEPROPERTYEX(DB_NAME(), 'Updateability'))) AS nvarchar(2000));"""
# Activation rejections proven before any SQL change.
ACTIVATION_REJECTIONS = ('RUNTIME_SECRET_UNAVAILABLE', 'RUNTIME_SECRET_INVALID', 'RUNTIME_PRINCIPAL_NOT_MINIMAL',
                         'MIGRATOR_LOGIN_ENABLED', 'APPROVED_SCHEMA_REQUIRED', 'APPLICATION_SESSIONS_ACTIVE',
                         'DATABASE_NOT_WRITABLE')


class Blocked(RuntimeError):
    status = 'BLOCKED'


class Retryable(Blocked):
    status = 'RETRYABLE'


class Unknown(Blocked):
    status = 'UNKNOWN'


class Failed(Blocked):
    """A settled failure whose effects are known."""

    status = 'FAILED'


def require(condition, code):
    if not condition:
        raise Blocked(code)


def read_file(path, *, uid=0, modes=(0o600, 0o644), limit=65536):
    storage.no_links(path)
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and
            stat.S_IMODE(info.st_mode) in modes and 0 < info.st_size <= limit,
            'BOOTSTRAP_FILE_PERMISSIONS')
    return path.read_bytes()


def sha256(body):
    return hashlib.sha256(body).hexdigest()


def journal(name, body):
    storage.put(STATE / name, json.dumps(body, sort_keys=True).encode(), mode=0o600)


def native_code(result):
    """Read SqlBackup's sanitized failure code from its last stderr line."""
    lines = (result.stderr or b'').strip().splitlines()
    try:
        value = json.loads(lines[-1][:512]) if lines else None
    except ValueError:
        return None
    code = value.get('Code') if isinstance(value, dict) and value.get('Status') == 'FAILED' else None
    return code if isinstance(code, str) and re.fullmatch(r'[A-Z0-9_]{1,64}', code) else None


def native_stages(result):
    """SqlBackup's own monotonic stage durations from its last stdout line; anything else is ignored."""
    lines = (result.stdout or b'').strip().splitlines()
    try:
        value = json.loads(lines[-1][:4096]) if lines else None
    except ValueError:
        return {}
    stages = value.get('StagesMs') if isinstance(value, dict) else None
    if not isinstance(stages, dict) or len(stages) > 16:
        return {}
    return {name: milliseconds for name, milliseconds in stages.items()
            if isinstance(name, str) and re.fullmatch(r'[A-Za-z]{1,32}', name) and
            type(milliseconds) is int and 0 <= milliseconds <= 86400000}


def utc_millis(seconds):
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(seconds)) + '.%03dZ' % int(seconds % 1 * 1000)


def storage_mode():
    """A new mount, one that an earlier command completed, or one that an interrupted command began.

    This only classifies the receipt: storage.prepare performs every check and reports its own code.
    """
    try:
        if not (storage.BINDING.exists() or storage.BINDING.is_symlink()):
            return 'EXECUTED'
        return 'VERIFIED' if storage.binding()['ready'] is True else 'RECONCILED'
    except (storage.StorageError, OSError, ValueError, KeyError, TypeError):
        return 'EXECUTED'


class Steps:
    """Monotonic step durations of one host command, its UTC start and how its mutation settled."""

    def __init__(self):
        self.started, self.origin = time.time(), time.monotonic()
        self.milliseconds, self.stages, self.mode = {}, {}, 'EXECUTED'

    def add(self, name, start, end=None):
        elapsed = int(((time.monotonic() if end is None else end) - start) * 1000)
        self.milliseconds[name] = self.milliseconds.get(name, 0) + max(0, elapsed)

    def receipt(self):
        value = {'startedAt': utc_millis(self.started), 'mode': self.mode, 'stepsMs': dict(self.milliseconds),
                 'totalMs': int((time.monotonic() - self.origin) * 1000)}
        if self.stages:
            value['databaseStagesMs'] = dict(self.stages)
        return value


def utc_seconds(value):
    """Parse a .NET UTC timestamp on the AMI's Python 3.10."""
    require(isinstance(value, str) and re.fullmatch(
        r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,7})?(?:Z|[+]00:00)', value),
        'BACKUP_RECEIPT_TIME_INVALID')
    from datetime import datetime, timezone
    whole = value[:19]
    fraction = re.search(r'[.]([0-9]+)', value)
    seconds = datetime.strptime(whole, '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
    return seconds + (int(fraction[1][:6].ljust(6, '0')) / 1e6 if fraction else 0)


PRODUCER_ACTIONS = ('start-backups', 'pause-backups', 'resume-backups')
# Last job states that host.py records; anything else is reported as UNKNOWN.
LAST_JOBS = ('NOT_OBSERVED', 'REMOTE_VERIFIED_CLEANUP_VERIFIED', 'OPERATOR_RESUMED', 'FAILED_OR_UNCONFIRMED',
             'UNKNOWN', 'STARTED')


class ProducerRefused(Exception):
    """A settled producer refusal whose receipt names the host, volume and producer state."""

    def __init__(self, receipt):
        super().__init__(receipt['code'])
        self.receipt = receipt


def admit_backups(binding, identity, receipt, action='start-backups'):
    """Producer start, pause or resume for the confirmed writer, separate from recovery bindings."""
    require(action in PRODUCER_ACTIONS and isinstance(binding, dict) and set(binding) ==
            {'schemaVersion', 'operation', 'accountId', 'region', 'instanceId', 'imageId', 'packageSha256',
             'configSha256', 'volumeId', 'writer'} and binding['schemaVersion'] == 1 and
            binding['operation'] == action, 'INVALID_BACKUP_START_BINDING')
    for name, pattern in {'accountId': r'[0-9]{12}', 'instanceId': r'i-[0-9a-f]{17}', 'imageId': r'ami-[0-9a-f]{17}',
                          'volumeId': r'vol-[0-9a-f]{17}', 'packageSha256': r'[0-9a-f]{64}',
                          'configSha256': r'[0-9a-f]{64}'}.items():
        require(isinstance(binding[name], str) and re.fullmatch(pattern, binding[name]), 'INVALID_BACKUP_START_BINDING')
    require(binding['region'] == 'us-east-1' and
            all(binding[name] == identity[name] for name in ('accountId', 'region', 'instanceId', 'imageId')),
            'INSTANCE_IDENTITY_MISMATCH')
    require(binding['packageSha256'] == receipt['packageSha256'], 'BAKED_PACKAGE_MISMATCH')
    writer = binding['writer']
    require(isinstance(writer, dict) and set(writer) == {'Generation', 'InstanceId', 'ProvisioningId',
                                                         'DataVolumeId', 'ActivatedUtc'} and
            type(writer['Generation']) is int and writer['Generation'] > 0 and
            writer['InstanceId'] == binding['instanceId'] and writer['DataVolumeId'] == binding['volumeId'] and
            isinstance(writer['ProvisioningId'], str) and re.fullmatch(r'[A-Za-z0-9._-]{1,128}', writer['ProvisioningId'])
            and isinstance(writer['ActivatedUtc'], str) and
            re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', writer['ActivatedUtc']),
            'INVALID_BACKUP_WRITER_LINEAGE')


def admit(binding, identity, receipt):
    require(set(binding) == {'schemaVersion', 'attemptId', 'accountId', 'region', 'instanceId',
                             'imageId', 'packageSha256', 'configSha256', 'caDerSha256',
                             'volumeId', 'source'} and binding['schemaVersion'] == 1,
            'INVALID_BOOTSTRAP_BINDING')
    for name, pattern in BINDING_PATTERNS.items():
        require(isinstance(binding[name], str) and re.fullmatch(pattern, binding[name]),
                'INVALID_BOOTSTRAP_BINDING')
    require(binding['region'] == 'us-east-1' and
            all(binding[name] == identity[name] for name in ('accountId', 'region', 'instanceId', 'imageId')),
            'INSTANCE_IDENTITY_MISMATCH')
    require(binding['packageSha256'] == receipt['packageSha256'], 'BAKED_PACKAGE_MISMATCH')
    source = binding['source']
    require(isinstance(source, dict) and source.get('kind') in SOURCES, 'INVALID_BOOTSTRAP_SOURCE')
    kind = source['kind']
    keys = {'kind'}
    if SOURCES[kind][0] == 'new':
        keys |= {'operationId', 'createResult'}
        storage.check_new_volume(binding['volumeId'], source.get('operationId'), source.get('createResult'))
    if kind == 'S3_BACKUP':
        keys |= {'manifestKey', 'manifestVersion'}
        require(isinstance(source.get('manifestKey'), str) and
                re.fullmatch(r'[a-z0-9/_-]{2,121}/runs/[0-9a-f]{32}/manifest\.json', source['manifestKey'])
                and isinstance(source.get('manifestVersion'), str) and source['manifestVersion'] != 'null'
                and re.fullmatch(r'[A-Za-z0-9+=_./-]{1,1024}', source['manifestVersion']),
                'EXACT_S3_SOURCE_REQUIRED')
    require(set(source) == keys, 'INVALID_BOOTSTRAP_SOURCE')


def admit_runtime(binding, identity, receipt, action):
    """Schema and runtime effects name the host's own recovery identity; neither carries a secret value."""
    extra = {'apply-schema': 'schemaSha256', 'activate-runtime': 'runtimeSecret'}[action]
    require(isinstance(binding, dict) and set(binding) == set(BINDING_PATTERNS) | {
                'schemaVersion', 'operation', 'region', 'generation', extra} and
            binding['schemaVersion'] == 1 and binding['operation'] == action and
            type(binding['generation']) is int and binding['generation'] > 0 and
            all(isinstance(binding[name], str) and re.fullmatch(pattern, binding[name])
                for name, pattern in BINDING_PATTERNS.items()), 'INVALID_RUNTIME_BINDING')
    require(binding['region'] == 'us-east-1' and
            all(binding[name] == identity[name] for name in ('accountId', 'region', 'instanceId', 'imageId')),
            'INSTANCE_IDENTITY_MISMATCH')
    require(binding['packageSha256'] == receipt['packageSha256'], 'BAKED_PACKAGE_MISMATCH')
    if action == 'apply-schema':
        require(binding['schemaSha256'] == SCHEMA_SHA256, 'APPROVED_SCHEMA_MISMATCH')
        return
    reference = binding['runtimeSecret']
    require(isinstance(reference, dict) and set(reference) == {'secretArn', 'versionId'} and
            all(isinstance(value, str) for value in reference.values()) and
            re.fullmatch(rf'arn:aws:secretsmanager:us-east-1:{binding["accountId"]}:secret:'
                         r'demo/dev/db/sql-app-password-[A-Za-z0-9]{6}', reference['secretArn']) and
            re.fullmatch(r'[A-Za-z0-9-]{32,64}', reference['versionId']), 'RUNTIME_SECRET_REFERENCE_INVALID')


def utc_now():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


class Host:
    def __init__(self, deadline, lock):
        self.deadline = deadline
        self.lock = lock
        self.sql_user = pwd.getpwnam('mssql')

    def remaining(self):
        seconds = self.deadline - time.time()
        if seconds <= 0:
            raise Retryable('BOOTSTRAP_DEADLINE_EXCEEDED')
        return seconds

    def run(self, *args, timeout=30, env=None, as_mssql=False, input=None):
        user = ({'user': self.sql_user.pw_uid, 'group': self.sql_user.pw_gid, 'extra_groups': []}
                if as_mssql else {})
        stream = {'stdin': subprocess.DEVNULL} if input is None else {'input': input}
        return subprocess.run(args, env=ENV | (env or {}), capture_output=True,
                              timeout=min(timeout, self.remaining()), pass_fds=(self.lock,), **stream, **user)

    def checked(self, *args, code, **kwargs):
        result = self.run(*args, **kwargs)
        require(result.returncode == 0, code)
        return result.stdout

    def wait(self, probe):
        while True:
            self.remaining()
            result = probe()
            if result:
                return result
            time.sleep(min(2, self.remaining()))

    # Step durations of this command; None outside the command entry point.
    steps = None

    def record(self, name, start, end=None):
        if self.steps is not None:
            self.steps.add(name, start, end)

    @contextlib.contextmanager
    def step(self, name):
        start = time.monotonic()
        try:
            yield
        finally:
            self.record(name, start)

    def settled(self, mode):
        """Whether this command executed its mutation, only verified it, or settled an interruption."""
        if self.steps is not None:
            self.steps.mode = mode

    def prepare_storage(self, binding):
        volume = binding['volumeId']
        source = binding['source']

        def visible():
            try:
                return storage.block_device(volume)
            except storage.StorageError as error:
                if str(error) != 'EBS_DEVICE_NOT_VISIBLE':
                    raise
                return None

        self.settled(storage_mode())
        with self.step('device'):
            self.wait(visible)
        self.remaining()
        with self.step('storage'):
            storage.prepare(volume, SOURCES[source['kind']][0], source.get('operationId'), source.get('createResult'))

    def verify_storage(self, binding):
        mounted = storage.binding()
        source = binding['source']
        require(mounted['volumeId'] == binding['volumeId'] and mounted['source'] == SOURCES[source['kind']][0]
                and mounted['operationId'] == source.get('operationId') and mounted['ready'],
                'STORAGE_BINDING_MISMATCH')
        self.prepare_storage(binding)

    def verify_tls(self, expected_ca, *, pair=None):
        pair = pair or tls_host.current(TLS)
        require(pair is not None, 'SQL_TLS_HANDOFF_REQUIRED')
        ca, leaf, key = (pair / name for name in ('ca.crt', 'server.crt', 'private/server.key'))
        require(all(path.exists() for path in (ca, leaf, key)), 'SQL_TLS_HANDOFF_REQUIRED')
        ca_bytes = read_file(ca, modes=(0o644,))
        leaf_bytes = read_file(leaf, modes=(0o644,))
        single_pem = rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?'
        require(all(re.fullmatch(single_pem, body) for body in (ca_bytes, leaf_bytes)),
                'SQL_TLS_ONE_CERTIFICATE_PER_FILE_REQUIRED')
        # Read permissions and bound size without copying the private key into Python.
        storage.no_links(key)
        info = key.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == self.sql_user.pw_uid
                and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 16384,
                'SQL_TLS_KEY_PERMISSIONS')
        der = self.checked('openssl', 'x509', '-in', str(ca), '-outform', 'DER', code='SQL_TLS_CA_INVALID')
        require(sha256(der) == expected_ca, 'SQL_TLS_CA_MISMATCH')
        self.checked('openssl', 'verify', '-CAfile', str(ca), '-no-CApath', '-no-CAstore',
                     '-x509_strict', '-purpose', 'sslserver', '-verify_hostname', HOSTNAME, str(leaf),
                     code='SQL_TLS_LEAF_INVALID')
        for extension, expected in (('basicConstraints', b'CA:FALSE'),
                                    ('extendedKeyUsage', b'TLS Web Server Authentication'),
                                    ('keyUsage', b'Digital Signature, Key Encipherment')):
            details = self.checked('openssl', 'x509', '-in', str(leaf), '-noout', '-ext', extension,
                                   code='SQL_TLS_LEAF_INVALID')
            require(details.partition(b'\n')[2].strip() == expected, 'SQL_TLS_LEAF_PROFILE_MISMATCH')
        extensions = self.checked('openssl', 'x509', '-in', str(leaf), '-noout', '-ext',
                                  'subjectAltName', code='SQL_TLS_LEAF_INVALID')
        require(extensions.partition(b'\n')[2].strip() == f'DNS:{HOSTNAME}'.encode(), 'SQL_TLS_SAN_MISMATCH')
        certificate_key = self.checked('openssl', 'x509', '-in', str(leaf), '-pubkey', '-noout',
                                       code='SQL_TLS_LEAF_INVALID')
        private_public = self.checked('openssl', 'pkey', '-in', str(key), '-pubout', '-passin', 'pass:',
                                      as_mssql=True, code='SQL_TLS_KEY_UNREADABLE')
        require(certificate_key == private_public, 'SQL_TLS_KEY_MISMATCH')
        if not TRUST.exists() or read_file(TRUST, modes=(0o644,)) != ca_bytes:
            storage.put(TRUST, ca_bytes)
        # Reconcile a previous interruption after copying the CA and before updating the trust store.
        verify = ('openssl', 'verify', '-CAfile', '/etc/ssl/certs/ca-certificates.crt',
                  '-no-CApath', '-no-CAstore', str(ca))
        if self.run(*verify).returncode:
            self.checked('update-ca-certificates', code='SQL_TLS_TRUST_UPDATE_FAILED')
            self.checked(*verify, code='SQL_TLS_TRUST_NOT_READY')

    def configure_backup(self, path, expected_sha, source):
        body = read_file(path)
        require(sha256(body) == expected_sha, 'SQL_CONFIG_HASH_MISMATCH')
        config = json.loads(body)
        require(set(config) <= CONFIG_KEYS and config.get('Database') == DATABASE and
                config.get('StagingDirectory') == str(SQL_HOME / 'backup/v2') and
                config.get('RestoreDirectory') == str(SQL_HOME / 'backup/v2-restores'),
                'SQL_CONFIG_SCOPE_MISMATCH')
        if source['kind'] == 'S3_BACKUP':
            require(source['manifestKey'].startswith(config['Prefix'] + '/runs/'), 'S3_BACKUP_PREFIX_MISMATCH')
        self.checked(str(PAYLOAD / 'bin/SqlBackup'), 'cloud-preview', '--config', str(path),
                     code='SQL_CONFIG_INVALID')
        for name in ('StagingDirectory', 'RestoreDirectory'):
            directory = Path(config[name])
            storage.no_links(directory)
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            # A root-owned directory can be the result of an interrupted first creation.
            info = directory.stat()
            require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and
                    ((info.st_uid, info.st_gid) == (self.sql_user.pw_uid, self.sql_user.pw_gid)
                     or ((info.st_uid, info.st_gid) == (0, 0) and not any(directory.iterdir()))),
                    'SQL_STAGING_PERMISSIONS')
            os.chown(directory, self.sql_user.pw_uid, self.sql_user.pw_gid)
            require(directory.stat().st_dev == Path('/').stat().st_dev, 'SQL_STAGING_MUST_BE_ON_ROOT')
        # The default backup unit is rendered at bake and stays disabled.
        storage.put(BACKUP_CONFIG, body)
        return config

    def sql(self, password, query, *, timeout=8, database='master'):
        return self.run(SQLCMD, '-S', 'tcp:127.0.0.1,1433', '-N', '-F', HOSTNAME,
                        '-U', 'sa', '-d', database, '-b', '-x', '-h', '-1', '-W', '-l', '2',
                        '-t', str(timeout), '-Q', query, env={'SQLCMDPASSWORD': password}, timeout=timeout + 3)

    def sql_script(self, password, script, database):
        """One reviewed script as sa over strict TLS. QUOTED_IDENTIFIER is ON, as for EF; the first error stops it."""
        result = self.run(SQLCMD, '-S', 'tcp:127.0.0.1,1433', '-N', '-F', HOSTNAME, '-b', '-x', '-I',
                          '-l', '5', '-t', '60', '-U', 'sa', '-d', database, '-i', '/dev/stdin', input=script,
                          env={'SQLCMDPASSWORD': password}, timeout=90)
        return result.returncode == 0

    def engine(self, pin):
        password_path = STATE / 'sa.secret'
        intent = STATE / 'engine-started.json'
        network = {'tlscert': str(TLS / 'current/server.crt'), 'tlskey': str(TLS / 'current/private/server.key'),
                   'tlsprotocols': '1.2', 'forceencryption': '1'}
        sql_config = SQL_HOME / 'mssql.conf'
        if sql_config.exists() or sql_config.is_symlink():
            parser = configparser.ConfigParser(interpolation=None)
            storage.no_links(sql_config)
            parser.read(sql_config)
            require(parser.has_section('network') and dict(parser['network']) == network,
                    'SQL_ENGINE_CONFIGURATION_DRIFT')
        else:
            require(not intent.exists(), 'SQL_ENGINE_CONFIGURATION_MISSING')
            storage.put(sql_config, ('[network]\n' + ''.join(f'{key} = {value}\n' for key, value in network.items())).encode())
        if not password_path.exists():
            require(not intent.exists(), 'SQL_BOOTSTRAP_CREDENTIAL_MISSING')
            storage.put(password_path, ('Host9!' + secrets.token_hex(32)).encode(), mode=0o600)
        password = read_file(password_path, modes=(0o600,), limit=128).decode()
        require(re.fullmatch(r'Host9![a-f0-9]{64}', password), 'SQL_BOOTSTRAP_CREDENTIAL_INVALID')
        master = SQL_HOME / 'data/master.mdf'

        if not intent.exists():
            require(not master.exists(), 'UNMANAGED_SQL_ENGINE')
            with self.step('engineSetup'):
                self.checked('systemctl', 'unmask', UNIT, code='SQL_UNMASK_FAILED')
                self.remaining()
                journal('engine-started.json', {'status': 'STARTED'})
                try:
                    # Setup may start SQL itself. Its storage dependency and TLS are already in place.
                    # A root volume freshly created from the image loads its blocks on first read, so
                    # setup can take several minutes; the command window still bounds it.
                    self.run('/opt/mssql/bin/mssql-conf', '-n', 'setup', timeout=900,
                             env={'MSSQL_PID': 'Express', 'ACCEPT_EULA': 'Y', 'MSSQL_SA_PASSWORD': password})
                except subprocess.TimeoutExpired:
                    pass
        if not master.is_file():
            # SQL can still be creating its system databases when setup returns or times out.
            try:
                self.wait(master.is_file)
            except Retryable:
                raise Unknown('SQL_ENGINE_SETUP_UNKNOWN') from None
        started, active = time.monotonic(), []
        self.checked('systemctl', 'start', '--no-block', UNIT, code='SQL_START_REQUEST_FAILED')
        query = ("SET NOCOUNT ON; SELECT CONCAT(CONVERT(int,SERVERPROPERTY('EngineEdition')), '|', "
                 "CONVERT(varchar(30),SERVERPROPERTY('ProductVersion')));")

        def ready():
            if self.run('systemctl', 'is-active', '--quiet', UNIT).returncode:
                return False
            if not active:
                active.append(time.monotonic())
            result = self.sql(password, query)
            if result.returncode:
                return False
            require(result.stdout.strip() == ('4|' + pin).encode(), 'SQL_EXPRESS_CU_MISMATCH')
            return True

        self.wait(ready)
        # Start until systemd reports the unit active, then until the first authenticated query.
        self.record('engineStart', started, active[0])
        self.record('firstQuery', active[0])
        self.checked('systemctl', 'enable', UNIT, code='SQL_ENABLE_FAILED')
        return password

    def native(self, action, password, config, source, *, served_certificate=None):
        args = [action, '--config', str(BACKUP_CONFIG)]
        if action == 'restore':
            args += ['--aws', '--ec2-role', '--manifest-key', source['manifestKey'],
                     '--manifest-version', source['manifestVersion']]
        connection = (f'Server=127.0.0.1,1433;User ID=sa;Password={password};Encrypt=Mandatory;'
                      f'TrustServerCertificate=False;HostNameInCertificate={HOSTNAME};Connect Timeout=5;Pooling=False')
        if served_certificate is not None:
            require(action == 'verify-database-layout' and
                    re.fullmatch(r'/etc/terragrunt-demo/sql-tls/pairs/[a-f0-9]{64}/server[.]crt', str(served_certificate)),
                    'LOCAL_TLS_READBACK_PATH_INVALID')
            connection += f';ServerCertificate={served_certificate}'
        timeout = 12 if action == 'verify-database-layout' else config.get('TimeoutSeconds', 600) + 5
        result = self.run(str(PAYLOAD / 'bin/SqlBackup'), *args, as_mssql=True,
                          env={'SQL_RESTORE_CONNECTION_STRING': connection}, timeout=timeout)
        self.native_code = native_code(result) if result.returncode else None
        if result.returncode == 0 and self.steps is not None:
            for name, milliseconds in native_stages(result).items():
                self.steps.stages[name] = self.steps.stages.get(name, 0) + milliseconds
        return result.returncode == 0

    def tls_live(self, pair):
        password = read_file(STATE / 'sa.secret', modes=(0o600,), limit=128).decode()
        config = json.loads(read_file(BACKUP_CONFIG))
        # The first fresh connection proves CA and hostname validation. The
        # second local-only connection confirms which validated leaf is live.
        return (self.native('verify-database-layout', password, config, {}) and
                self.native('verify-database-layout', password, config, {}, served_certificate=pair / 'server.crt'))

    def restart_sql(self):
        self.checked('systemctl', 'restart', '--no-block', UNIT, code='SQL_TLS_RESTART_FAILED')

    def secret_value(self, reference, name, account, prefix):
        """Read one exact secret version with the instance role. The value stays in this process."""
        require(set(reference) == {'secretArn', 'versionId'} and re.fullmatch(
            rf'arn:aws:secretsmanager:us-east-1:{account}:secret:demo/dev/db/{name}-[A-Za-z0-9]{{6}}',
            reference['secretArn']) and re.fullmatch(r'[A-Za-z0-9-]{32,64}', reference['versionId']),
            prefix + '_SECRET_REFERENCE_INVALID')
        result = self.checked('aws', 'secretsmanager', 'get-secret-value', '--region', 'us-east-1', '--output', 'json',
                              '--secret-id', reference['secretArn'], '--version-id', reference['versionId'],
                              env={'AWS_MAX_ATTEMPTS': '1', 'AWS_PAGER': ''}, code=prefix + '_SECRET_UNAVAILABLE')
        require(len(result) <= 4096, prefix + '_SECRET_INVALID')
        envelope = json.loads(result)
        require((envelope['ARN'], envelope['VersionId']) == (reference['secretArn'], reference['versionId']),
                prefix + '_SECRET_VERSION_MISMATCH')
        return envelope['SecretString']

    def probe_login(self, reference, password, account):
        secret = json.loads(self.secret_value(reference, 'sql-health-probe', account, 'SQL_PROBE'))
        require(set(secret) == {'username', 'password'} and secret['username'] == 'sql_health_probe' and
                isinstance(secret['password'], str) and re.fullmatch(r'[ -~]{12,128}', secret['password']),
                'SQL_PROBE_SECRET_INVALID')
        probe_password = secret['password']
        escaped = probe_password.replace("'", "''")
        sql = f"""SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF SUSER_ID(N'sql_health_probe') IS NULL
    CREATE LOGIN [sql_health_probe] WITH PASSWORD = N'{escaped}', CHECK_POLICY = ON;
IF EXISTS (SELECT 1 FROM sys.server_role_members WHERE member_principal_id = SUSER_ID(N'sql_health_probe'))
   OR EXISTS (SELECT 1 FROM sys.server_permissions WHERE grantee_principal_id = SUSER_ID(N'sql_health_probe')
              AND (permission_name <> 'CONNECT SQL' OR state <> 'G'))
    THROW 51000, 'Probe server grants refused', 1;
USE [demodb];
IF DATABASE_PRINCIPAL_ID(N'sql_health_probe') IS NULL CREATE USER [sql_health_probe] FOR LOGIN [sql_health_probe];
IF EXISTS (SELECT 1 FROM sys.database_role_members WHERE member_principal_id = DATABASE_PRINCIPAL_ID(N'sql_health_probe'))
   OR EXISTS (SELECT 1 FROM sys.database_permissions WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID(N'sql_health_probe')
              AND (permission_name <> 'CONNECT' OR state <> 'G'))
   OR EXISTS (SELECT 1 FROM sys.schemas WHERE principal_id = DATABASE_PRINCIPAL_ID(N'sql_health_probe'))
    THROW 51000, 'Probe database grants refused', 1;
ALTER USER [sql_health_probe] WITH LOGIN = [sql_health_probe];
COMMIT;
GO
"""
        base = (SQLCMD, '-S', 'tcp:127.0.0.1,1433', '-N', '-F', HOSTNAME, '-b', '-x', '-l', '5', '-t', '10')
        self.checked(*base, '-U', 'sa', '-d', 'master', '-i', '/dev/stdin', input=sql.encode(),
                     env={'SQLCMDPASSWORD': password}, code='SQL_PROBE_LOGIN_SETUP_UNCONFIRMED')
        self.checked(*base, '-U', 'sql_health_probe', '-d', DATABASE, '-Q', 'SELECT 1;',
                     env={'SQLCMDPASSWORD': probe_password}, code='SQL_PROBE_LOGIN_VERIFICATION_FAILED')

    def recover(self, binding, config_path, receipt, probe=None):
        marker = STATE / 'database.json'
        record = json.loads(read_file(marker, modes=(0o600,))) if marker.exists() else {}
        stage = record.get('status')
        source = binding['source']
        if stage == 'STARTED' and source['kind'] == 'S3_BACKUP':
            # Layout alone cannot prove that S3 applied the bound version.
            raise Unknown('SQL_RESTORE_RESULT_UNKNOWN')
        if stage == 'FAILED':
            require(source['kind'] == 'S3_BACKUP' and record.get('code') in RESTORE_REJECTIONS.values(),
                    'INVALID_DATABASE_JOURNAL')
            raise Failed(record['code'])
        self.verify_storage(binding)
        with self.step('config'):
            config = self.configure_backup(config_path, binding['configSha256'], source)
        with self.step('tls'):
            self.verify_tls(binding['caDerSha256'])
        password = self.engine(receipt['packages']['mssql-server'].rsplit('-', 1)[0])
        verify = 'verify-database-layout'

        if stage == 'VERIFIED':
            self.settled('VERIFIED')
            with self.step('layout'):
                require(self.native(verify, password, config, source), 'SQL_DATABASE_LAYOUT_DRIFT')
            if source['kind'] == 'S3_BACKUP':
                with self.step('cleanup'):
                    self.discard_restore_download(config)
            if probe is not None:
                with self.step('probe'):
                    self.probe_login(probe, password, binding['accountId'])
            return
        if stage == 'STARTED':
            # Readback settles an interrupted create or attach; it is never executed again.
            self.settled('RECONCILED')
            try:
                with self.step('layout'):
                    layout = self.native(verify, password, config, source)
                with self.step('checkdb'):
                    verified = layout and self.sql(password, f'DBCC CHECKDB ([{DATABASE}]) WITH NO_INFOMSGS,ALL_ERRORMSGS;',
                                                   timeout=config.get('TimeoutSeconds', 600)).returncode == 0
            except (OSError, subprocess.SubprocessError, Retryable):
                verified = False
            if not verified:
                raise Unknown('SQL_DATABASE_RESULT_UNKNOWN')
        else:
            require(stage is None, 'INVALID_DATABASE_JOURNAL')
            self.remaining()
            journal('database.json', {'status': 'STARTED'})
            self.native_code = None
            try:
                with self.step('database'):
                    completed = self.native(SOURCES[source['kind']][1], password, config, source)
            except (OSError, subprocess.SubprocessError, Retryable):
                completed, self.native_code = False, None
            if not completed:
                rejection = RESTORE_REJECTIONS.get(self.native_code) if source['kind'] == 'S3_BACKUP' else None
                if rejection is not None:
                    # Restore never runs again on this candidate; the coordinator chooses another attempt.
                    journal('database.json', {'status': 'FAILED', 'code': rejection})
                    raise Failed(rejection)
                raise Unknown('SQL_RESTORE_RESULT_UNKNOWN' if source['kind'] == 'S3_BACKUP'
                              else 'SQL_DATABASE_RESULT_UNKNOWN')
        journal('database.json', {'status': 'VERIFIED'})
        if source['kind'] == 'S3_BACKUP':
            # Only after the receipt: a started, unknown or rejected restore keeps its staged copy.
            with self.step('cleanup'):
                self.discard_restore_download(config)
        if probe is not None:
            with self.step('probe'):
                self.probe_login(probe, password, binding['accountId'])

    def discard_restore_download(self, config):
        """Remove the staged S3 copy of the single restore that database.json records as VERIFIED."""
        root = Path(config['RestoreDirectory'])
        storage.no_links(root)
        # SqlBackup stages a restore in one private random directory that holds only download.bak.
        runs = [entry for entry in root.iterdir() if entry.name != 'operation.lock']
        require(len(runs) <= 1 and all(re.fullmatch(r'[0-9a-f]{32}', entry.name) for entry in runs),
                'RESTORE_STAGING_UNEXPECTED')
        for entry in runs:
            directory = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                names = os.listdir(directory)
                require(os.fstat(directory).st_uid == self.sql_user.pw_uid and set(names) <= {'download.bak'},
                        'RESTORE_STAGING_UNEXPECTED')
                if names:
                    info = os.stat('download.bak', dir_fd=directory, follow_symlinks=False)
                    require(stat.S_ISREG(info.st_mode) and info.st_uid == self.sql_user.pw_uid,
                            'RESTORE_STAGING_UNEXPECTED')
                    os.unlink('download.bak', dir_fd=directory)
            finally:
                os.close(directory)
            os.rmdir(entry)

    def recovered(self, binding, receipt):
        """This host's verified database, storage, TLS pair and running engine, named by the effect binding."""
        path, database = STATE / 'binding.json', STATE / 'database.json'
        require(path.exists() and database.exists(), 'VERIFIED_SQL_DATABASE_REQUIRED')
        recovered = json.loads(read_file(path, modes=(0o600,)))
        require(json.loads(read_file(database, modes=(0o600,))).get('status') == 'VERIFIED' and
                all(recovered[name] == binding[name] for name in BINDING_PATTERNS), 'VERIFIED_SQL_DATABASE_REQUIRED')
        self.verify_storage(recovered)
        with self.step('tls'):
            self.verify_tls(recovered['caDerSha256'])
        return recovered, self.engine(receipt['packages']['mssql-server'].rsplit('-', 1)[0])

    def runtime_facts(self, password):
        result = self.sql(password, FACTS, timeout=15, database=DATABASE)
        require(result.returncode == 0, 'SQL_RUNTIME_FACTS_UNAVAILABLE')
        values = result.stdout.decode().strip().split('|')
        require(len(values) == len(FACT_FIELDS), 'SQL_RUNTIME_FACTS_INVALID')
        facts = dict(zip(FACT_FIELDS, values))
        for name in ('objects', 'serverExtras', 'databaseExtras', 'grants', 'unexpectedGrants', 'sessions'):
            require(facts[name].isdigit(), 'SQL_RUNTIME_FACTS_INVALID')
            facts[name] = int(facts[name])
        facts['migrations'] = sorted(facts['migrations'].split(',')) if facts['migrations'] else []
        return facts

    @staticmethod
    def approved_schema(facts):
        return (facts['migrations'] == MIGRATIONS and facts['columns'] == SCHEMA_COLUMNS and
                facts['primaryKey'] == 'PK_DemoTexts')

    @staticmethod
    def minimal_runtime(facts):
        return (facts['runtimeUser'] in ('MAPPED', 'ORPHANED') and facts['serverExtras'] == 0 and
                facts['databaseExtras'] == 0 and facts['grants'] == RUNTIME_GRANTS and facts['unexpectedGrants'] == 0)

    def activated(self, facts):
        return (facts['runtimeLogin'] == 'ENABLED' and facts['runtimeUser'] == 'MAPPED' and
                self.minimal_runtime(facts) and facts['migratorLogin'] != 'ENABLED' and
                self.approved_schema(facts) and facts['updateability'] == 'READ_WRITE')

    def apply_schema(self, binding, receipt):
        """Apply the approved EF script and a disabled runtime principal to this host's own new database."""
        recovered, password = self.recovered(binding, receipt)
        require(recovered['source']['kind'] == 'EMPTY_DATABASE', 'SCHEMA_REQUIRES_NEW_DATABASE')
        script = read_file(SCHEMA, modes=(0o644,))
        require(sha256(script) == SCHEMA_SHA256, 'APPROVED_SCHEMA_MISMATCH')
        marker = STATE / 'schema.json'
        state = json.loads(read_file(marker, modes=(0o600,))) if marker.exists() else None
        require(state is None or (state.get('schemaSha256') == SCHEMA_SHA256 and
                                  state.get('status') in ('STARTED', 'APPLIED')), 'INVALID_SCHEMA_JOURNAL')
        self.settled({None: 'EXECUTED', 'STARTED': 'RECONCILED', 'APPLIED': 'VERIFIED'}[state and state['status']])
        if state is None:
            with self.step('preflight'):
                facts = self.runtime_facts(password)
            if facts['objects'] or (facts['runtimeLogin'], facts['migratorLogin'], facts['runtimeUser']) != ('ABSENT',) * 3:
                raise Failed('SCHEMA_TARGET_NOT_EMPTY')
            self.remaining()
            journal('schema.json', {'status': 'STARTED', 'schemaSha256': SCHEMA_SHA256})
            # The runtime login is created disabled with a discarded password; activation sets the real one.
            principal = f"""SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF SUSER_ID(N'{RUNTIME_LOGIN}') IS NOT NULL OR SUSER_ID(N'{MIGRATOR_LOGIN}') IS NOT NULL
    THROW 51000, 'Application login requires review', 1;
CREATE LOGIN [{RUNTIME_LOGIN}] WITH PASSWORD = N'Unused9!{secrets.token_hex(32)}', CHECK_POLICY = ON;
ALTER LOGIN [{RUNTIME_LOGIN}] DISABLE;
USE [{DATABASE}];
CREATE USER [{RUNTIME_LOGIN}] FOR LOGIN [{RUNTIME_LOGIN}];
GRANT SELECT, INSERT ON OBJECT::dbo.DemoTexts TO [{RUNTIME_LOGIN}];
GRANT SELECT ON OBJECT::dbo.__EFMigrationsHistory TO [{RUNTIME_LOGIN}];
COMMIT;
GO
"""
            try:
                with self.step('schema'):
                    applied = self.sql_script(password, script, DATABASE)
                with self.step('principal'):
                    applied = applied and self.sql_script(password, principal.encode(), 'master')
            except (OSError, subprocess.SubprocessError, Retryable):
                applied = False
            if not applied:
                raise Unknown('SQL_SCHEMA_RESULT_UNKNOWN')
        with self.step('verify'):
            facts = self.runtime_facts(password)
        prepared = (self.approved_schema(facts) and self.minimal_runtime(facts) and facts['runtimeUser'] == 'MAPPED' and
                    facts['migratorLogin'] == 'ABSENT')
        if state is None or state['status'] == 'STARTED':
            # An interrupted application is never repeated; only complete evidence settles it.
            if not (prepared and facts['runtimeLogin'] == 'DISABLED'):
                raise Unknown('SQL_SCHEMA_RESULT_UNKNOWN')
            journal('schema.json', {'status': 'APPLIED', 'schemaSha256': SCHEMA_SHA256})
        else:
            require(prepared and facts['runtimeLogin'] in ('DISABLED', 'ENABLED'), 'SQL_SCHEMA_DRIFT')
        return {'status': 'SQL_SCHEMA_APPLIED', 'instanceId': binding['instanceId'], 'volumeId': binding['volumeId'],
                'attemptId': binding['attemptId'], 'schemaSha256': SCHEMA_SHA256, 'migrations': MIGRATIONS}

    def runtime_secret(self, reference, account):
        try:
            value = self.secret_value(reference, 'sql-app-password', account, 'RUNTIME')
        except Blocked as error:
            raise Failed('RUNTIME_SECRET_UNAVAILABLE' if str(error) == 'RUNTIME_SECRET_UNAVAILABLE'
                         else 'RUNTIME_SECRET_INVALID') from None
        except (ValueError, KeyError, TypeError):
            raise Failed('RUNTIME_SECRET_INVALID') from None
        if not (isinstance(value, str) and re.fullmatch(r'[ -~]{12,128}', value)):
            raise Failed('RUNTIME_SECRET_INVALID')
        return value

    def admitted(self, runtime_password):
        with self.step('admission'):
            return self.runtime_admitted(runtime_password)

    def runtime_admitted(self, runtime_password):
        """The API's own admission query and its migration-history read, over a new strict-TLS runtime login."""
        query = 'SET NOCOUNT ON;' + RUNTIME_INSPECTION + 'SELECT COUNT_BIG(*) FROM dbo.__EFMigrationsHistory;'
        result = self.run(SQLCMD, '-S', 'tcp:127.0.0.1,1433', '-N', '-F', HOSTNAME, '-U', RUNTIME_LOGIN,
                          '-d', DATABASE, '-b', '-x', '-h', '-1', '-W', '-s', '|', '-l', '5', '-t', '15', '-Q', query,
                          env={'SQLCMDPASSWORD': runtime_password}, timeout=20)
        lines = [line.strip() for line in (result.stdout or b'').decode(errors='replace').splitlines() if line.strip()]
        return (result.returncode == 0 and len(lines) == 2 and lines[0].split('|') == ['0'] * 24 + ['1', '1'] and
                lines[1] == str(len(MIGRATIONS)))

    def activate_runtime(self, binding, receipt):
        """Enable only the runtime login of this verified host with the exact secret version A authorized."""
        _, password = self.recovered(binding, receipt)
        reference = binding['runtimeSecret']
        scope = {'runtimeSecret': reference, 'generation': binding['generation']}
        marker = STATE / 'runtime.json'
        state = json.loads(read_file(marker, modes=(0o600,))) if marker.exists() else None
        require(state is None or (state.get('status') in ('STARTED', 'ACTIVATED') and
                                  all(state.get(key) == value for key, value in scope.items())),
                'RUNTIME_ACTIVATION_CONFLICT')
        with self.step('secret'):
            runtime_password = self.runtime_secret(reference, binding['accountId'])
        with self.step('preflight'):
            facts = self.runtime_facts(password)
        if state is not None and state['status'] == 'ACTIVATED':
            # Repeat: verify without another SQL change.
            self.settled('VERIFIED')
            require(self.activated(facts) and self.admitted(runtime_password), 'SQL_RUNTIME_ACTIVATION_DRIFT')
        else:
            # A first run, or an interrupted one whose atomic batch either committed or left nothing behind.
            self.settled('RECONCILED' if state is not None else 'EXECUTED')
            if not (state is not None and self.activated(facts) and self.admitted(runtime_password)):
                self.settled('EXECUTED')
                if facts['runtimeLogin'] == 'ENABLED':
                    raise (Unknown('SQL_RUNTIME_ACTIVATION_UNKNOWN') if state else Blocked('UNMANAGED_RUNTIME_LOGIN'))
                if not self.approved_schema(facts):
                    raise Failed('APPROVED_SCHEMA_REQUIRED')
                if not self.minimal_runtime(facts):
                    raise Failed('RUNTIME_PRINCIPAL_NOT_MINIMAL')
                if facts['migratorLogin'] == 'ENABLED':
                    raise Failed('MIGRATOR_LOGIN_ENABLED')
                if facts['sessions']:
                    raise Failed('APPLICATION_SESSIONS_ACTIVE')
                if facts['updateability'] != 'READ_WRITE':
                    raise Failed('DATABASE_NOT_WRITABLE')
                if state is None:
                    self.remaining()
                    journal('runtime.json', dict(scope, status='STARTED'))
                try:
                    with self.step('activation'):
                        changed = self.sql_script(password, self.activation_batch(runtime_password).encode(), 'master')
                except (OSError, subprocess.SubprocessError, Retryable):
                    changed = False
                with self.step('verify'):
                    facts = self.runtime_facts(password) if changed else None
                if not (facts and self.activated(facts) and self.admitted(runtime_password)):
                    raise Unknown('SQL_RUNTIME_ACTIVATION_UNKNOWN')
            state = dict(scope, status='ACTIVATED', activatedAt=utc_now())
            journal('runtime.json', state)
        return {'status': 'SQL_RUNTIME_ACTIVATED', 'instanceId': binding['instanceId'], 'volumeId': binding['volumeId'],
                'attemptId': binding['attemptId'], 'generation': binding['generation'], 'runtimeLogin': RUNTIME_LOGIN,
                'runtimeSecretVersionId': reference['versionId'], 'migratorLogin': facts['migratorLogin'],
                'migrations': MIGRATIONS, 'activatedAt': state['activatedAt']}

    @staticmethod
    def activation_batch(runtime_password):
        """One transaction: login with the exact password, user remap, minimal grants rechecked, then enable."""
        escaped = runtime_password.replace("'", "''")
        return f"""SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF EXISTS (SELECT 1 FROM sys.dm_exec_sessions WHERE is_user_process = 1
           AND login_name IN (N'{RUNTIME_LOGIN}', N'{MIGRATOR_LOGIN}'))
    THROW 51000, 'APPLICATION_SESSIONS_ACTIVE', 1;
IF EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'{MIGRATOR_LOGIN}' AND is_disabled = 0)
    THROW 51000, 'MIGRATOR_LOGIN_ENABLED', 1;
IF EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'{RUNTIME_LOGIN}' AND is_disabled = 0)
    THROW 51000, 'UNMANAGED_RUNTIME_LOGIN', 1;
IF SUSER_ID(N'{RUNTIME_LOGIN}') IS NULL
    CREATE LOGIN [{RUNTIME_LOGIN}] WITH PASSWORD = N'{escaped}', CHECK_POLICY = ON;
ELSE
    ALTER LOGIN [{RUNTIME_LOGIN}] WITH PASSWORD = N'{escaped}';
IF EXISTS (SELECT 1 FROM sys.server_role_members WHERE member_principal_id = SUSER_ID(N'{RUNTIME_LOGIN}'))
   OR EXISTS (SELECT 1 FROM sys.server_permissions WHERE grantee_principal_id = SUSER_ID(N'{RUNTIME_LOGIN}')
              AND NOT (permission_name = 'CONNECT SQL' AND state = 'G'))
    THROW 51000, 'RUNTIME_PRINCIPAL_NOT_MINIMAL', 1;
USE [{DATABASE}];
IF DATABASE_PRINCIPAL_ID(N'{RUNTIME_LOGIN}') IS NULL
    THROW 51000, 'RUNTIME_PRINCIPAL_NOT_MINIMAL', 1;
ALTER USER [{RUNTIME_LOGIN}] WITH LOGIN = [{RUNTIME_LOGIN}];
IF EXISTS (SELECT 1 FROM sys.database_role_members WHERE member_principal_id = DATABASE_PRINCIPAL_ID(N'{RUNTIME_LOGIN}'))
   OR EXISTS (SELECT 1 FROM sys.schemas WHERE principal_id = DATABASE_PRINCIPAL_ID(N'{RUNTIME_LOGIN}'))
   OR EXISTS (SELECT 1 FROM sys.objects WHERE principal_id = DATABASE_PRINCIPAL_ID(N'{RUNTIME_LOGIN}'))
   OR (SELECT COUNT(*) FROM sys.database_permissions
       WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID(N'{RUNTIME_LOGIN}')) <> {RUNTIME_GRANTS}
   OR EXISTS (SELECT 1 FROM sys.database_permissions
              WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID(N'{RUNTIME_LOGIN}') AND NOT ({ALLOWED_GRANT}))
    THROW 51000, 'RUNTIME_PRINCIPAL_NOT_MINIMAL', 1;
USE [master];
ALTER LOGIN [{RUNTIME_LOGIN}] ENABLE;
COMMIT;
GO
"""

    def backup_credentials(self, password, config):
        """Create host-local backup and verification logins, remapping the restored database user."""
        backup, verify = LOGINS
        secrets_by_login = {login: 'Synthetic!' + secrets.token_hex(24) for login in LOGINS}
        sql = f"""SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF SUSER_ID(N'{backup}') IS NOT NULL OR SUSER_ID(N'{verify}') IS NOT NULL
    THROW 51000, 'Existing backup login requires review', 1;
CREATE LOGIN [{backup}] WITH PASSWORD = N'{secrets_by_login[backup]}', CHECK_POLICY = ON;
CREATE LOGIN [{verify}] WITH PASSWORD = N'{secrets_by_login[verify]}', CHECK_POLICY = ON;
USE [master];
CREATE USER [{verify}] FOR LOGIN [{verify}];
GRANT CREATE DATABASE TO [{verify}];
USE [{DATABASE}];
IF DATABASE_PRINCIPAL_ID(N'{backup}') IS NULL CREATE USER [{backup}] FOR LOGIN [{backup}];
ALTER USER [{backup}] WITH LOGIN = [{backup}];
ALTER ROLE [db_backupoperator] ADD MEMBER [{backup}];
IF EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r
           ON r.principal_id = m.role_principal_id
           WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(N'{backup}') AND r.name <> N'db_backupoperator')
   OR EXISTS (SELECT 1 FROM sys.database_permissions WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID(N'{backup}')
              AND (permission_name <> 'CONNECT' OR state <> 'G'))
    THROW 51000, 'Backup database grants refused', 1;
COMMIT;
GO
"""
        self.checked(SQLCMD, '-S', 'tcp:127.0.0.1,1433', '-N', '-F', HOSTNAME, '-b', '-x', '-l', '5', '-t', '30',
                     '-U', 'sa', '-d', 'master', '-i', '/dev/stdin', input=sql.encode(),
                     env={'SQLCMDPASSWORD': password}, code='SQL_BACKUP_LOGIN_SETUP_UNCONFIRMED')
        storage.no_links(BACKUP_CREDENTIALS)
        BACKUP_CREDENTIALS.mkdir(mode=0o700, parents=True, exist_ok=True)
        storage.owned_directory(BACKUP_CREDENTIALS, 0, 0, 0o700)
        for name, login, database in (('backup-connection', backup, config['Database']),
                                      ('verify-connection', verify, 'master')):
            connection = (f'Server=127.0.0.1,1433;Database={database};User ID={login};'
                          f'Password={secrets_by_login[login]};Encrypt=Mandatory;TrustServerCertificate=False;'
                          f'HostNameInCertificate={HOSTNAME};Connect Timeout=10')
            storage.put(BACKUP_CREDENTIALS / name, connection.encode(), mode=0o600)
        storage.put(BACKUP_DROP_IN, ('[Service]\nLoadCredential=\n' + ''.join(
            f'LoadCredential={name}:{BACKUP_CREDENTIALS / name}\n'
            for name in ('backup-connection', 'verify-connection'))).encode())

    def start_backups(self, binding):
        """Bind the writer lineage, enable the hourly producer and report its first run."""
        writer = binding['writer']
        recovered = json.loads(read_file(STATE / 'binding.json', modes=(0o600,)))
        database = STATE / 'database.json'
        require(database.exists() and json.loads(read_file(database, modes=(0o600,))).get('status') == 'VERIFIED' and
                (recovered['volumeId'], recovered['configSha256'], recovered['attemptId']) ==
                (binding['volumeId'], binding['configSha256'], writer['ProvisioningId']),
                'VERIFIED_SQL_WRITER_REQUIRED')
        self.verify_storage(recovered)
        body = read_file(BACKUP_CONFIG)
        require(sha256(body) == binding['configSha256'], 'SQL_CONFIG_HASH_MISMATCH')
        config = json.loads(body)
        lineage = json.dumps(writer, sort_keys=True).encode()
        marker = STATE / 'backups.json'
        state = json.loads(read_file(marker, modes=(0o600,))) if marker.exists() else None
        # The mode describes the producer setup, which runs once: an interrupted setup is settled from its
        # journal. Every invocation still executes and reports its own backup run.
        self.settled({None: 'EXECUTED', 'ENABLED': 'VERIFIED'}.get(state and state.get('status'), 'RECONCILED'))
        if state is None:
            require(not any(path.exists() or path.is_symlink() for path in
                            (BACKUP_WRITER, BACKUP_DROP_IN, BACKUP_CREDENTIALS)), 'UNMANAGED_BACKUP_PRODUCER')
            self.remaining()
            journal('backups.json', {'status': 'STARTED', 'writer': writer})
            password = read_file(STATE / 'sa.secret', modes=(0o600,), limit=128).decode()
            with self.step('credentials'):
                self.backup_credentials(password, config)
            storage.put(BACKUP_WRITER, lineage)
            state = {'status': 'PROVISIONED', 'writer': writer}
            journal('backups.json', state)
        require(state.get('writer') == writer, 'BACKUP_WRITER_CONFLICT')
        if state['status'] == 'STARTED':
            # Logins or credential files may exist without the local receipt.
            raise Unknown('BACKUP_PRODUCER_SETUP_UNKNOWN')
        require(state['status'] in ('PROVISIONED', 'ENABLED') and read_file(BACKUP_WRITER, modes=(0o644,)) == lineage,
                'BACKUP_PRODUCER_STATE_INVALID')
        with self.step('timer'):
            self.checked('systemctl', 'daemon-reload', code='SQL_BACKUP_UNITS_RELOAD_FAILED')
            self.checked('systemctl', 'enable', '--now', 'sql-backup.timer', code='SQL_BACKUP_TIMER_ENABLE_FAILED')
        journal('backups.json', {'status': 'ENABLED', 'writer': writer})
        started = time.time()
        try:
            # The oneshot finishes before systemctl returns; the timer keeps hourly runs.
            with self.step('firstRun'):
                self.run('systemctl', 'start', 'sql-backup.service', timeout=max(1, self.remaining() - 10))
        except subprocess.TimeoutExpired:
            raise Unknown('FIRST_BACKUP_RESULT_UNKNOWN') from None
        return self.first_backup(config, writer, started)

    def enabled_producer(self, binding):
        """The producer that start-backups enabled for exactly this writer lineage and configuration."""
        writer = binding['writer']
        marker = STATE / 'backups.json'
        state = json.loads(read_file(marker, modes=(0o600,))) if marker.exists() else None
        require(state is not None and state.get('status') == 'ENABLED' and state.get('writer') == writer and
                read_file(BACKUP_WRITER, modes=(0o644,)) == json.dumps(writer, sort_keys=True).encode() and
                sha256(read_file(BACKUP_CONFIG)) == binding['configSha256'], 'ENABLED_BACKUP_PRODUCER_REQUIRED')
        return writer

    def producer_control(self, action, wait):
        """The packaged host.py, as the service user, so its control files keep their owner."""
        result = self.run('/usr/bin/python3', '-I', '-B', str(PAYLOAD / 'host.py'), action,
                          '--config', str(BACKUP_CONFIG), '--wait-seconds', str(wait), as_mssql=True, timeout=wait + 15)
        output = (result.stdout if result.returncode == 0 else result.stderr).strip()
        try:
            body = json.loads(output) if 0 < len(output) <= 4096 else {}
        except ValueError:
            body = {}
        return result.returncode, body if isinstance(body, dict) else {}

    def pause_backups(self, binding):
        """Stop scheduling, inhibit the producer, then wait boundedly for an active run without killing it."""
        writer = self.enabled_producer(binding)
        base = {'instanceId': binding['instanceId'], 'volumeId': binding['volumeId'], 'generation': writer['Generation']}
        journal('producer.json', {'status': 'PAUSING', 'writer': writer})
        # The timer first: an inhibited scheduled run would otherwise record a failed job every hour.
        with self.step('timer'):
            self.checked('systemctl', 'stop', 'sql-backup.timer', code='SQL_BACKUP_TIMER_STOP_FAILED')
        wait = max(1, min(600, int(self.remaining()) - 20))
        with self.step('quiescence'):
            code, body = self.producer_control('inhibit', wait)
        if code == 0 and body.get('Status') == 'INHIBITED_LOCAL_IDLE':
            last = body.get('RemoteOutcome')
            journal('producer.json', {'status': 'PAUSED', 'writer': writer})
            return dict(base, status='BACKUPS_PAUSED', producer='INHIBITED',
                        lastJob=last if last in LAST_JOBS else 'UNKNOWN')
        if code != 0 and body.get('Code') == 'JOB_ACTIVE':
            raise ProducerRefused(dict(base, status='FAILED', code='BACKUP_JOB_ACTIVE', producer='INHIBITED'))
        raise Unknown('BACKUP_PAUSE_RESULT_UNKNOWN')

    def resume_backups(self, binding):
        """Lift the inhibition, then restore the hourly schedule. Never replays a remote effect."""
        writer = self.enabled_producer(binding)
        base = {'instanceId': binding['instanceId'], 'volumeId': binding['volumeId'], 'generation': writer['Generation']}
        journal('producer.json', {'status': 'RESUMING', 'writer': writer})
        with self.step('inhibition'):
            code, body = self.producer_control('resume', 0)
        if code != 0 or body.get('Status') != 'RESUMED':
            raise Unknown('BACKUP_RESUME_RESULT_UNKNOWN')
        with self.step('timer'):
            self.checked('systemctl', 'start', 'sql-backup.timer', code='SQL_BACKUP_TIMER_START_FAILED')
        journal('producer.json', {'status': 'RESUMED', 'writer': writer})
        return dict(base, status='BACKUPS_RESUMED', producer='ENABLED', lastJob='OPERATOR_RESUMED')

    def first_backup(self, config, writer, started):
        staging = Path(config['StagingDirectory'])
        attempt_path = staging / 'last-attempt.json'
        if not attempt_path.exists():
            raise Unknown('FIRST_BACKUP_RESULT_UNKNOWN')
        attempt = json.loads(read_file(attempt_path, uid=self.sql_user.pw_uid, modes=(0o600,)))
        result = {'status': 'BACKUPS_STARTED', 'instanceId': writer['InstanceId'], 'volumeId': writer['DataVolumeId'],
                  'generation': writer['Generation'], 'producer': 'ENABLED'}
        if utc_seconds(attempt.get('Utc')) < started - 1:
            raise Unknown('FIRST_BACKUP_RESULT_UNKNOWN')
        if attempt.get('Stage') == 'FAILED':
            code = attempt.get('Code')
            return dict(result, firstRun='FAILED', firstRunCode=code if isinstance(code, str) and
                        re.fullmatch(r'[A-Z0-9_]{1,64}', code) else 'BACKUP_FAILED')
        if attempt.get('Stage') != 'REMOTE_VERIFIED':
            raise Unknown('FIRST_BACKUP_RESULT_UNKNOWN')
        receipt = json.loads(read_file(staging / 'last-success.json', uid=self.sql_user.pw_uid, modes=(0o600,)))
        manifest = receipt['Manifest']
        require(manifest['Id'] == attempt['Id'] and manifest['Writer'] == writer and
                receipt['ManifestKey'] == f"{config['Prefix']}/runs/{attempt['Id']}/manifest.json" and
                isinstance(receipt['ManifestVersion'], str) and receipt['ManifestVersion'] not in ('', 'null'),
                'FIRST_BACKUP_RECEIPT_MISMATCH')
        return dict(result, firstRun='REMOTE_VERIFIED', manifestKey=receipt['ManifestKey'],
                    manifestVersion=receipt['ManifestVersion'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare-storage', 'recover-database', 'prepare-csr', 'install-tls',
                                           'apply-schema', 'activate-runtime', *PRODUCER_ACTIONS))
    parser.add_argument('--binding', type=Path, required=True)
    parser.add_argument('--deadline-unix', type=int, required=True)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--probe-secret', type=Path)
    parser.add_argument('--tls-artifact', type=Path)
    args = parser.parse_args()
    require(os.geteuid() == 0, 'ROOT_REQUIRED')
    os.umask(0o022)
    require(0 < args.deadline_unix - time.time() <= 1800, 'INVALID_BOOTSTRAP_DEADLINE')
    require((args.config is not None) == (args.action == 'recover-database'), 'SQL_CONFIG_ARGUMENT_REQUIRED_FOR_RECOVERY')
    require((args.probe_secret is not None) == (args.action == 'recover-database'), 'SQL_PROBE_REFERENCE_REQUIRED_FOR_RECOVERY')
    require((args.tls_artifact is not None) == (args.action == 'install-tls'), 'TLS_ARTIFACT_ARGUMENT_MISMATCH')
    binding = json.loads(read_file(args.binding))
    receipt = json.loads(read_file(PAYLOAD / 'image-receipt.json', modes=(0o644,)))
    identity = HostPort().identity()
    tls_operation = args.action in ('prepare-csr', 'install-tls')
    runtime_operation = args.action in ('apply-schema', 'activate-runtime')
    if args.action in PRODUCER_ACTIONS:
        admit_backups(binding, identity, receipt, args.action)
    elif runtime_operation:
        admit_runtime(binding, identity, receipt, args.action)
    elif not tls_operation:
        admit(binding, identity, receipt)
    storage.no_links(STATE)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    storage.owned_directory(STATE, 0, 0, 0o700)
    with os.fdopen(os.open(STATE / 'operation.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+b') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Retryable('SQL_BOOTSTRAP_ALREADY_RUNNING') from None
        path = STATE / 'binding.json'
        host = Host(args.deadline_unix, lock.fileno())
        if tls_operation:
            require(binding.get('deadlineEpoch') == args.deadline_unix, 'TLS_DEADLINE_MISMATCH')
            tls_host.admit(binding, identity, json.loads(read_file(path, modes=(0o600,))))
            if args.action == 'prepare-csr':
                return tls_host.prepare(host, TLS, binding)
            return tls_host.install(host, TLS, binding, json.loads(read_file(args.tls_artifact, limit=16384)))
        # The success receipt carries these timings; TLS and failure receipts keep their exact fields.
        host.steps = Steps()
        if args.action == 'start-backups':
            return dict(host.start_backups(binding), timings=host.steps.receipt())
        if args.action == 'pause-backups':
            return dict(host.pause_backups(binding), timings=host.steps.receipt())
        if args.action == 'resume-backups':
            return dict(host.resume_backups(binding), timings=host.steps.receipt())
        if args.action == 'apply-schema':
            return dict(host.apply_schema(binding, receipt), timings=host.steps.receipt())
        if args.action == 'activate-runtime':
            return dict(host.activate_runtime(binding, receipt), timings=host.steps.receipt())
        if path.exists():
            require(json.loads(read_file(path, modes=(0o600,))) == binding, 'BOOTSTRAP_BINDING_CONFLICT')
        else:
            require(args.action == 'prepare-storage', 'PREPARE_STORAGE_REQUIRED')
            journal('binding.json', binding)
        if args.action == 'prepare-storage':
            host.prepare_storage(binding)
            status = 'VOLUME_MOUNTED'
        else:
            host.recover(binding, args.config, receipt, json.loads(read_file(args.probe_secret, limit=1024)))
            status = 'SQL_DATABASE_VERIFIED'
        return {'status': status, 'instanceId': binding['instanceId'], 'volumeId': binding['volumeId'],
                'attemptId': binding['attemptId'], 'sourceKind': binding['source']['kind'],
                'timings': host.steps.receipt()}


if __name__ == '__main__':
    try:
        print(json.dumps(main()))
    except ProducerRefused as error:
        print(json.dumps(error.receipt))
        raise SystemExit(1) from None
    except Blocked as error:
        print(json.dumps({'status': error.status, 'code': str(error)}))
        raise SystemExit(1) from None
    except storage.StorageError as error:
        print(json.dumps({'status': 'BLOCKED', 'code': str(error)}))
        raise SystemExit(1) from None
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print(json.dumps({'status': 'BLOCKED', 'code': 'SQL_BOOTSTRAP_HOST_OPERATION_FAILED'}))
        raise SystemExit(1) from None
