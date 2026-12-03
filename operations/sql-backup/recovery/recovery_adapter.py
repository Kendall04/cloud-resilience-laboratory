"""START/POLL technical operations for an isolated SQL recovery candidate."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
import time

from package import CONFIG_KEYS
from recovery_aws import DATA_DEVICE, EffectFailed, Unavailable, Rejected, require, timestamp
from sql_backups import BackupRejected, BackupStore

OPERATIONS = ('prepare_sql_instance', 'prepare_recovery_volume', 'recover_database',
              'provision_sql_tls', 'renew_sql_tls', 'start_sql_backups', 'apply_sql_schema', 'activate_sql_runtime',
              'pause_sql_backups', 'resume_sql_backups')
# Producer operations name the writer's backup lineage; the others must not.
PRODUCER_OPERATIONS = ('start_sql_backups', 'pause_sql_backups', 'resume_sql_backups')
TLS_OPERATIONS = ('provision_sql_tls', 'renew_sql_tls')
# INITIALIZE builds the first writer from a blank volume before any writer exists (generation 0 to 1).
# RECOVER prepares and activates a candidate for the next generation. MAINTENANCE acts on the confirmed writer.
MODES = {'INITIALIZE': ('prepare_sql_instance', 'prepare_recovery_volume', 'provision_sql_tls', 'recover_database',
                        'apply_sql_schema'),
         'RECOVER': ('prepare_sql_instance', 'prepare_recovery_volume', 'provision_sql_tls', 'recover_database',
                     'activate_sql_runtime'),
         'MAINTENANCE': ('renew_sql_tls', 'start_sql_backups', 'activate_sql_runtime', 'pause_sql_backups',
                         'resume_sql_backups')}
REQUEST_SCOPE = {'schemaVersion', 'command', 'operation', 'operationId', 'incidentId',
                 'environment', 'attemptId', 'leaseEpoch'}
START_FIELDS = {'mode', 'activeGeneration', 'candidateGeneration', 'bindingRef',
                'authorizationRef', 'deadlineAt', 'input'}
# Every other operation targets one host and its data volume.
INPUTS = {'prepare_sql_instance': {'targetAzId'}, 'prepare_recovery_volume': {'targetAzId', 'instanceId', 'selectedSource'},
          'recover_database': {'instanceId', 'volumeId', 'selectedSource'}}
ORIGINAL_VOLUME = 'ORIGINAL_VOLUME'
EBS_SNAPSHOT = 'EBS_SNAPSHOT'
S3_BACKUP = 'S3_BACKUP'
EMPTY_DATABASE = 'EMPTY_DATABASE'
RUNTIME_SECRET = r'demo/dev/db/sql-app-password-[A-Za-z0-9]{6}'
CREATED_VOLUME_EVIDENCE = ('recoveryPoint', 'volumeProvisioningId', 'volumeTiming')
S3_VERSION = r'[A-Za-z0-9._+=/-]{1,1024}'
# Host codes raised before SQL RESTORE runs; any other host failure stays UNKNOWN.
RESTORE_FAILURES = ('BACKUP_MANIFEST_REJECTED', 'BACKUP_CONTENT_REJECTED', 'BACKUP_READ_FAILED',
                    'BACKUP_VERIFYONLY_FAILED', 'RESTORE_SPACE_INSUFFICIENT', 'RESTORE_TARGET_NOT_EMPTY')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def epoch(value):
    require(isinstance(value, str) and re.fullmatch(
        r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z', value),
        'INVALID_UTC_TIMESTAMP')
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()
    except ValueError:
        raise Rejected('INVALID_UTC_TIMESTAMP') from None


def utc(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace('+00:00', 'Z')


def confirmed_time(value):
    """A time that AWS itself reported; an absent or unreadable value is omitted, never estimated."""
    try:
        return timestamp(value)
    except (Rejected, AttributeError, TypeError, ValueError):
        return None


def host_timing(steps, execution):
    """Timeline facts of one SSM host command: the agent's execution window and the host's own steps."""
    window = {name: execution[field] for name, field in (('executionStartedAt', 'ssmStartedAt'),
                                                         ('executionEndedAt', 'ssmEndedAt')) if execution.get(field)}
    return {key: value for key, value in (('confirmed', window), ('host', steps)) if value}


def _instant(value):
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp() if isinstance(value, str) else None
    except ValueError:
        return None


def _milliseconds(start, end):
    start, end = _instant(start), _instant(end)
    return int((end - start) * 1000) if start is not None and end is not None and end >= start else None


def operation_timeline(row):
    """Sanitized technical timeline of one receipt: correlation IDs, effects and measured intervals.

    Adapter times are the adapter's clock when it recorded or first observed a fact; `confirmed`
    times are reported by AWS. A duration exists only between two recorded points. This is the
    candidate's technical preparation, not system recovery, and a point's age is not a demonstrated RPO.
    """
    request, timeline = row['request'], row.get('timeline') or {}
    admission = Admission.decode(row['admission'])
    result = row.get('result') or {}
    effects = []
    for action, dispatch in sorted(row['dispatches'].items(), key=lambda item: item[1]['requestedAt']):
        facts = timeline.get('effects', {}).get(action, {})
        confirmed = facts.get('confirmed') or {}
        requested, acknowledged, observed = dispatch['requestedAt'], facts.get('acknowledgedAt'), facts.get('observedAt')
        effect = {'effect': action, 'requestedAt': utc(requested),
                  'state': 'OBSERVED' if action in row['observations'] else 'PENDING',
                  'acknowledgement': ('RECORDED' if acknowledged is not None else
                                      'UNCONFIRMED' if facts.get('unconfirmedAt') is not None else 'NOT_RECORDED'),
                  # Settled by readback without a recorded service acknowledgement.
                  'reconciledByReadback': observed is not None and acknowledged is None}
        effect.update({name: utc(facts[name]) for name in ('acknowledgedAt', 'unconfirmedAt', 'runningObservedAt',
                                                            'observedAt') if facts.get(name) is not None})
        effect.update({name: value for name, value in (('remoteId', dispatch.get('remoteId')),
                                                       ('remoteCode', facts.get('remoteCode')), ('confirmed', confirmed),
                                                       ('host', facts.get('host')), ('hydration', facts.get('hydration')))
                       if value})
        effect['durationsMs'] = {name: value for name, value in (
            ('untilAcknowledged', _milliseconds(requested, acknowledged)),
            ('untilObserved', _milliseconds(requested, observed)),
            ('execution', _milliseconds(confirmed.get('executionStartedAt'), confirmed.get('executionEndedAt'))),
            ('observationLag', _milliseconds(confirmed.get('executionEndedAt'), observed))) if value is not None}
        effects.append(effect)
    completed = timeline.get('completedAt')
    # MAINTENANCE acts on the registered writer: there is no recovery source, and the writer correlates.
    writer = admission.origin if request['mode'] == 'MAINTENANCE' else None
    point = result.get('recoveryPoint') or next(
        (dispatch['metadata'] for dispatch in row['dispatches'].values() if dispatch.get('metadata')), None)
    if point is None and writer is None and admission.source_kind == ORIGINAL_VOLUME and admission.fence:
        point = {'sourceKind': ORIGINAL_VOLUME, 'consistency': 'EBS_CRASH_CONSISTENT_AT_FENCE',
                 'sourceTerminationObservedAt': admission.fence.termination_observed_at}
    value = {'schema': 'sql-operation-timeline.v1', 'evidenceRef': request_key(request),
             **{key: request[key] for key in ('environment', 'incidentId', 'attemptId', 'operationId', 'operation',
                                              'mode', 'activeGeneration', 'candidateGeneration')},
             'provisioningId': writer.provisioning_id if writer else request['attemptId'],
             'instanceId': (request['input'].get('instanceId') or result.get('instanceId') or
                            (writer.instance_id if writer else None)),
             'volumeId': (request['input'].get('volumeId') or result.get('volumeId') or
                          (writer.data_volume_id if writer else None)),
             'sourceKind': None if writer else admission.source_kind, 'sourceRef': admission.source_ref(),
             'status': row.get('status') or 'IN_PROGRESS', 'code': row.get('code'),
             'startedAt': utc(row['started']), 'completedAt': utc(completed) if completed is not None else None,
             'durationMs': _milliseconds(row['started'], completed), 'effects': effects}
    if point:
        value['recoveryPoint'] = point
    return value


def identifier(value, expression=r'[A-Za-z0-9._:/#-]{1,200}'):
    return isinstance(value, str) and re.fullmatch(expression, value)


def request_key(request, operation=None):
    return 'sql-operation#' + digest([request['environment'], request['incidentId'],
                                     request['attemptId'], operation or request['operation']])


def candidate_target(candidate, data_volume_id):
    return {key: candidate[key] for key in ('instanceId', 'rootVolumeId', 'provisioningId', 'launchClientToken',
                                            'availabilityZone', 'availabilityZoneId')} | {
        'dataVolumeId': data_volume_id}


def launch_token(request, admission):
    """EC2 ClientToken of the attempt's only candidate, bound to its source writer or initialization."""
    source = admission.origin.instance_id if admission.origin else admission.initialization.source_ref
    return digest({'slot': request_key(request), 'binding': asdict(admission.deployment),
                   'source': source, 'generation': request['candidateGeneration']})


def launch_target(admission, token, provisioning_id):
    binding, source = admission.deployment, admission.origin
    target = {'availabilityZoneId': binding.availability_zone_id, 'provisioningId': provisioning_id,
              'launchClientToken': token}
    if source is None:
        return target | {'initializationRef': admission.initialization.source_ref}
    return target | {'sourceInstanceId': source.instance_id, 'sourceRootVolumeId': source.root_volume_id,
                     'sourceProvisioningId': source.provisioning_id, 'dataVolumeId': source.data_volume_id}


def validate_request(request):
    require(isinstance(request, dict) and request.get('command') in ('START', 'POLL'),
            'INVALID_OPERATION_REQUEST')
    start = request['command'] == 'START'
    require(set(request) == REQUEST_SCOPE | (START_FIELDS if start else set()) and
            type(request['schemaVersion']) is int and request['schemaVersion'] == 1 and
            request['environment'] == 'dev' and request['operation'] in OPERATIONS and
            type(request['leaseEpoch']) is int and request['leaseEpoch'] > 0 and
            all(identifier(request[key]) for key in ('operationId', 'incidentId', 'attemptId')) and
            identifier(request['attemptId'], r'[A-Za-z0-9._-]{1,128}'), 'INVALID_OPERATION_REQUEST')
    if not start:
        return
    mode, action = request['mode'], request['operation']
    active, candidate = request['activeGeneration'], request['candidateGeneration']
    require(isinstance(mode, str) and action in MODES.get(mode, ()) and type(active) is int and
            type(candidate) is int and
            ((active, candidate) == (0, 1) if mode == 'INITIALIZE' else
             active > 0 and (candidate == active if mode == 'MAINTENANCE' else candidate > active)) and
            all(identifier(request[key]) for key in ('bindingRef', 'authorizationRef')), 'INVALID_START_SCOPE')
    epoch(request['deadlineAt'])
    inputs = request['input']
    require(isinstance(inputs, dict) and set(inputs) == INPUTS.get(action, {'instanceId', 'volumeId'}),
            'INVALID_OPERATION_INPUT')
    if 'selectedSource' in inputs:
        source = inputs['selectedSource']
        kinds = (EMPTY_DATABASE,) if mode == 'INITIALIZE' else (ORIGINAL_VOLUME, EBS_SNAPSHOT, S3_BACKUP)
        require(isinstance(source, dict) and set(source) == {'kind', 'sourceRef'} and
                source['kind'] in kinds and identifier(source['sourceRef']) and
                identifier(inputs['instanceId'], r'i-[0-9a-f]{17}'), 'INVALID_RECOVERY_SOURCE')
    if 'instanceId' in inputs:
        require(identifier(inputs['instanceId'], r'i-[0-9a-f]{17}'), 'INVALID_INSTANCE_ID')
    if 'targetAzId' in inputs:
        require(identifier(inputs['targetAzId'], r'[a-z0-9-]+-az[0-9]+'), 'INVALID_TARGET_AZ')
    if 'volumeId' in inputs:
        require(identifier(inputs['volumeId'], r'vol-[0-9a-f]{17}'), 'INVALID_VOLUME_ID')


@dataclass(frozen=True)
class Deployment:
    account_id: str
    region: str
    vpc_id: str
    subnet_id: str
    availability_zone: str
    availability_zone_id: str
    management_group_id: str
    service_group_id: str
    template_id: str
    template_version: str
    image_id: str
    image_inputs_sha256: str
    sql_product_version: str
    profile_arn: str
    root_device: str
    data_key_arn: str
    package_sha256: str
    config_sha256: str
    ca_der_sha256: str
    document_name: str
    document_version: str
    document_sha256: str
    snapshot_policy_id: str = ''
    snapshot_max_age_seconds: int = 14400
    data_volume_size_gib: int = 20
    backup_max_age_seconds: int = 14400
    backup_retention_days: int = 7


@dataclass(frozen=True)
class WriterOrigin:
    source_ref: str
    instance_id: str
    root_volume_id: str
    data_volume_id: str
    generation: int
    availability_zone: str
    availability_zone_id: str
    created_at: str
    snapshot_id: str
    provisioning_id: str


@dataclass(frozen=True)
class SnapshotSelection:
    source_ref: str
    snapshot_id: str
    started_at: str
    volume_size_gib: int
    writer_activated_at: str
    writer_deactivated_at: str | None = None


@dataclass(frozen=True)
class BackupSelection:
    """Exact S3 point and the writer lineage that A admitted for it."""

    source_ref: str
    manifest_key: str
    manifest_version: str
    backup_version: str
    sha256: str
    bytes: int
    started_at: str
    writer_generation: int
    writer_instance_id: str
    writer_provisioning_id: str
    writer_data_volume_id: str
    writer_activated_at: str
    writer_deactivated_at: str | None = None
    max_age_seconds: int = 14400
    # A's explicit decision record for an earlier generation or a longer age bound.
    decision_ref: str = ''


@dataclass(frozen=True)
class BackupProducer:
    """A's authenticated evidence that this writer generation is active."""

    evidence_ref: str
    activated_at: str


@dataclass(frozen=True)
class Fence:
    evidence_ref: str
    account_id: str
    region: str
    incident_id: str
    attempt_id: str
    lease_epoch: int
    source_instance_id: str
    source_root_volume_id: str
    data_volume_id: str
    candidate_instance_id: str
    writer_generation: int
    original_delete_on_termination: bool
    source_reentry_excluded: bool
    retention_observed_at: str
    termination_observed_at: str


@dataclass(frozen=True)
class TlsHandoff:
    evidence_ref: str
    instance_id: str
    volume_id: str
    ca_der_sha256: str


@dataclass(frozen=True)
class TlsPlan:
    document_name: str
    document_version: str
    document_sha256: str
    issuer_arn: str
    renew_before_days: int = 30


@dataclass(frozen=True)
class Initialization:
    """A's decision to commission the first writer on a new blank volume while no writer exists."""

    source_ref: str
    decision_ref: str


@dataclass(frozen=True)
class RuntimeActivation:
    """A's reservation naming the only host allowed to enable the runtime login, and its exact secret version."""

    evidence_ref: str
    runtime_secret: dict


@dataclass(frozen=True)
class Admission:
    """Projection of trusted coordinator records. This is never caller input."""

    execution_id: str
    lease_expires_at: int
    deployment: Deployment
    origin: WriterOrigin | None
    fence: Fence | None = None
    tls: TlsHandoff | None = None
    public_backup_config: str = ''
    snapshot: SnapshotSelection | None = None
    tls_plan: TlsPlan | None = None
    probe_secret: dict | None = None
    backup: BackupSelection | None = None
    producer: BackupProducer | None = None
    initialization: Initialization | None = None
    activation: RuntimeActivation | None = None

    @property
    def source_kind(self):
        return (EBS_SNAPSHOT if self.snapshot else S3_BACKUP if self.backup else
                EMPTY_DATABASE if self.initialization else ORIGINAL_VOLUME)

    @property
    def label(self):
        return ('snapshot' if self.snapshot else 'backup' if self.backup else
                'empty' if self.initialization else 'original')

    @property
    def created_volume(self):
        return self.snapshot is not None or self.backup is not None or self.initialization is not None

    def source_ref(self):
        point = self.snapshot or self.backup or self.initialization or self.origin
        return point.source_ref

    @classmethod
    def decode(cls, value):
        return cls(value['execution_id'], value['lease_expires_at'],
                   Deployment(**value['deployment']), WriterOrigin(**value['origin']) if value['origin'] else None,
                   Fence(**value['fence']) if value['fence'] else None,
                   TlsHandoff(**value['tls']) if value['tls'] else None, value['public_backup_config'],
                   SnapshotSelection(**value['snapshot']) if value['snapshot'] else None,
                   TlsPlan(**value['tls_plan']) if value['tls_plan'] else None, value['probe_secret'],
                   BackupSelection(**value['backup']) if value['backup'] else None,
                   BackupProducer(**value['producer']) if value['producer'] else None,
                   Initialization(**value['initialization']) if value['initialization'] else None,
                   RuntimeActivation(**value['activation']) if value['activation'] else None)

    def verify(self, request, now):
        binding = self.deployment
        source = self.origin
        inputs = request['input']
        require(type(self.lease_expires_at) is int and now < self.lease_expires_at and
                epoch(request['deadlineAt']) <= self.lease_expires_at, 'LEASE_DEADLINE_MISMATCH')
        require(identifier(self.execution_id) and identifier(binding.account_id, r'[0-9]{12}') and
                binding.region == 'us-east-1' and binding.management_group_id != binding.service_group_id and
                binding.root_device != DATA_DEVICE and
                identifier(binding.template_version, r'[1-9][0-9]*') and
                identifier(binding.document_version, r'[1-9][0-9]*') and
                all(identifier(value, r'[0-9a-f]{64}') for value in
                    (binding.image_inputs_sha256, binding.package_sha256, binding.config_sha256,
                     binding.ca_der_sha256, binding.document_sha256)) and
                identifier(binding.data_key_arn, f'arn:aws:kms:{binding.region}:{binding.account_id}:key/[a-f0-9-]+'),
                'DEPLOYMENT_BINDING_INVALID')
        require(self.activation is None or request['operation'] == 'activate_sql_runtime',
                'RUNTIME_ACTIVATION_SCOPE_INVALID')
        if request['mode'] == 'INITIALIZE':
            return self.verify_initialization(request)
        require(self.initialization is None and source is not None and source.generation == request['activeGeneration'] and
                not (self.snapshot and self.backup) and
                identifier(source.instance_id, r'i-[0-9a-f]{17}') and
                identifier(source.provisioning_id, r'[A-Za-z0-9._-]{1,128}') and
                all(identifier(value, r'vol-[0-9a-f]{17}') for value in
                    (source.root_volume_id, source.data_volume_id)) and
                source.root_volume_id != source.data_volume_id and epoch(source.created_at) <= now and
                (source.snapshot_id == '' or identifier(source.snapshot_id, r'snap-[0-9a-f]{17}')),
                'WRITER_PROVENANCE_INVALID' if self.created_volume else 'ORIGINAL_PROVENANCE_INVALID')
        zone_matches = (source.availability_zone == binding.availability_zone,
                        source.availability_zone_id == binding.availability_zone_id)
        target_zone = inputs.get('targetAzId', binding.availability_zone_id) == binding.availability_zone_id
        if self.backup:
            # A restore into a new volume can use the writer's AZ or another admitted AZ.
            require(target_zone and zone_matches in ((True, True), (False, False)), 'BACKUP_TARGET_ZONE_INVALID')
            self.verify_backup_binding(request, now)
        else:
            require(target_zone and zone_matches == ((False, False) if self.snapshot else (True, True)),
                    'SNAPSHOT_REQUIRES_OTHER_AZ' if self.snapshot else 'ORIGINAL_REQUIRES_SAME_AZ')
        if self.snapshot:
            self.verify_snapshot_binding(now)
        if request['operation'] in PRODUCER_OPERATIONS:
            return self.verify_producer(request, now)
        require(self.producer is None, 'BACKUP_PRODUCER_SCOPE_INVALID')
        if request['operation'] == 'activate_sql_runtime':
            return self.verify_activation(request, now)
        if request['operation'] == 'prepare_sql_instance':
            return
        if request['operation'] in TLS_OPERATIONS:
            self.verify_tls_plan()
            if request['mode'] == 'MAINTENANCE':
                require(self.snapshot is None and self.backup is None and (inputs['instanceId'], inputs['volumeId']) ==
                        (source.instance_id, source.data_volume_id), 'TLS_ACTIVE_WRITER_REQUIRED')
            else:
                require(inputs['instanceId'] != source.instance_id, 'TLS_CANDIDATE_REQUIRED')
            return
        require(inputs['instanceId'] != source.instance_id and
                inputs['selectedSource'] == {'kind': self.source_kind, 'sourceRef': self.source_ref()},
                'RECOVERY_SOURCE_MISMATCH')
        if self.backup:
            store = self.backup_store()
            require(self.backup.bytes <= store.max_bytes, 'INVALID_BACKUP_SELECTION')
            try:
                store.run_id(self.backup.manifest_key)
            except BackupRejected as error:
                raise Rejected(str(error)) from None
        if not self.created_volume:
            require(inputs.get('volumeId', source.data_volume_id) == source.data_volume_id,
                    'ORIGINAL_PROVENANCE_INVALID')
            self.verify_fence(request, now)
        if request['operation'] == 'recover_database':
            self.verify_host_config(inputs)

    def verify_initialization(self, request):
        """The first writer starts from a new blank volume; nothing may name an earlier writer or point."""
        binding, point, inputs = self.deployment, self.initialization, request['input']
        require(self.origin is None and self.fence is None and self.snapshot is None and self.backup is None and
                self.producer is None and point is not None and identifier(point.source_ref) and
                identifier(point.decision_ref) and type(binding.data_volume_size_gib) is int and
                1 <= binding.data_volume_size_gib <= 16384, 'INITIALIZATION_AUTHORIZATION_REQUIRED')
        empty = {'kind': EMPTY_DATABASE, 'sourceRef': point.source_ref}
        require(inputs.get('targetAzId', binding.availability_zone_id) == binding.availability_zone_id and
                inputs.get('selectedSource', empty) == empty, 'RECOVERY_SOURCE_MISMATCH')
        if request['operation'] == 'provision_sql_tls':
            self.verify_tls_plan()
        elif request['operation'] == 'recover_database':
            self.verify_host_config(inputs)

    def verify_activation(self, request, now):
        """A's reservation and exact runtime secret; a replacement candidate also needs the source fence."""
        activation, binding, inputs, source = self.activation, self.deployment, request['input'], self.origin
        secret = activation.runtime_secret if activation else None
        require(activation is not None and identifier(activation.evidence_ref) and isinstance(secret, dict) and
                set(secret) == {'secretArn', 'versionId'} and
                identifier(secret['secretArn'],
                           rf'arn:aws:secretsmanager:{binding.region}:{binding.account_id}:secret:{RUNTIME_SECRET}') and
                identifier(secret['versionId'], r'[A-Za-z0-9-]{32,64}'), 'RUNTIME_ACTIVATION_AUTHORIZATION_REQUIRED')
        if request['mode'] == 'MAINTENANCE':
            require(self.snapshot is None and self.backup is None and self.fence is None and
                    (inputs['instanceId'], inputs['volumeId']) == (source.instance_id, source.data_volume_id),
                    'RUNTIME_ACTIVE_WRITER_REQUIRED')
            return
        require(inputs['instanceId'] != source.instance_id, 'RUNTIME_CANDIDATE_REQUIRED')
        self.verify_fence(request, now)

    def verify_tls_plan(self):
        plan, binding = self.tls_plan, self.deployment
        require(plan is not None and identifier(plan.document_name, r'[A-Za-z0-9_.-]{3,128}') and
                identifier(plan.document_version, r'[1-9][0-9]*') and
                identifier(plan.document_sha256, r'[a-f0-9]{64}') and
                identifier(plan.issuer_arn, rf'arn:aws:lambda:{binding.region}:{binding.account_id}:function:[A-Za-z0-9_-]+:[1-9][0-9]*')
                and type(plan.renew_before_days) is int and 1 <= plan.renew_before_days <= 90,
                'TLS_DEPLOYMENT_BINDING_INVALID')

    def verify_snapshot_binding(self, now):
        binding, point = self.deployment, self.snapshot
        require(identifier(binding.snapshot_policy_id, r'policy-[0-9a-f]{17}') and
                type(binding.snapshot_max_age_seconds) is int and binding.snapshot_max_age_seconds > 0 and
                identifier(point.source_ref) and identifier(point.snapshot_id, r'snap-[0-9a-f]{17}') and
                type(point.volume_size_gib) is int and point.volume_size_gib > 0,
                'INVALID_SNAPSHOT_BINDING')
        started = epoch(point.started_at)
        active = epoch(point.writer_activated_at)
        cutoff = point.writer_deactivated_at
        require(epoch(self.origin.created_at) <= active <= started <= now and
                (cutoff is None or started < epoch(cutoff) <= now), 'SNAPSHOT_OUTSIDE_WRITER_WINDOW')

    def verify_producer(self, request, now):
        source, producer, inputs = self.origin, self.producer, request['input']
        require(producer is not None and self.snapshot is None and self.backup is None and
                identifier(producer.evidence_ref) and
                (inputs['instanceId'], inputs['volumeId']) == (source.instance_id, source.data_volume_id) and
                identifier(producer.activated_at, r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z') and
                epoch(source.created_at) <= epoch(producer.activated_at) <= now, 'ACTIVE_WRITER_REQUIRED')
        self.backup_store()

    def lineage(self):
        """Writer identity that the producer embeds in every manifest."""
        source = self.origin
        return {'Generation': source.generation, 'InstanceId': source.instance_id,
                'ProvisioningId': source.provisioning_id, 'DataVolumeId': source.data_volume_id,
                'ActivatedUtc': self.producer.activated_at}

    def verify_backup_binding(self, request, now):
        binding, point, source = self.deployment, self.backup, self.origin
        retention = binding.backup_retention_days
        horizon = (retention - 1) * 86400 if type(retention) is int else 0
        require(type(binding.data_volume_size_gib) is int and 1 <= binding.data_volume_size_gib <= 16384 and
                type(retention) is int and 2 <= retention <= 30 and
                type(binding.backup_max_age_seconds) is int and 0 < binding.backup_max_age_seconds <= horizon,
                'INVALID_BACKUP_BINDING')
        require(identifier(point.source_ref) and
                identifier(point.manifest_key, r'[a-z0-9][a-z0-9/_-]{1,120}/runs/[0-9a-f]{32}/manifest[.]json') and
                all(identifier(value, S3_VERSION) and value != 'null'
                    for value in (point.manifest_version, point.backup_version)) and
                identifier(point.sha256, r'[0-9a-f]{64}') and type(point.bytes) is int and point.bytes > 0 and
                type(point.writer_generation) is int and 0 < point.writer_generation <= source.generation and
                identifier(point.writer_instance_id, r'i-[0-9a-f]{17}') and
                identifier(point.writer_provisioning_id, r'[A-Za-z0-9._-]{1,128}') and
                identifier(point.writer_data_volume_id, r'vol-[0-9a-f]{17}') and
                type(point.max_age_seconds) is int and 0 < point.max_age_seconds <= horizon and
                (point.decision_ref == '' or identifier(point.decision_ref)), 'INVALID_BACKUP_SELECTION')
        current = (point.writer_generation, point.writer_instance_id, point.writer_provisioning_id,
                   point.writer_data_volume_id) == (source.generation, source.instance_id, source.provisioning_id,
                                                    source.data_volume_id)
        require(current or point.writer_generation < source.generation, 'BACKUP_WRITER_LINEAGE_MISMATCH')
        # Earlier generations and other age bounds are A's explicit decision, never a default.
        require((current and point.max_age_seconds == binding.backup_max_age_seconds) or point.decision_ref,
                'BACKUP_SELECTION_REQUIRES_DECISION')
        started, active = epoch(point.started_at), epoch(point.writer_activated_at)
        cutoff = point.writer_deactivated_at
        require(active <= started <= now and (cutoff is None or started < epoch(cutoff) <= now) and
                (not current or epoch(source.created_at) <= active), 'BACKUP_OUTSIDE_WRITER_WINDOW')

    def backup_store(self):
        binding = self.deployment
        body = self.public_backup_config.encode()
        require(0 < len(body) <= 4096 and hashlib.sha256(body).hexdigest() == binding.config_sha256,
                'PUBLIC_SQL_CONFIG_HASH_MISMATCH')
        try:
            return BackupStore.from_config(binding.account_id, binding.region, json.loads(body),
                                           binding.backup_retention_days)
        except BackupRejected as error:
            raise Rejected(str(error)) from None

    def verify_fence(self, request, now):
        binding, source = self.deployment, self.origin
        inputs = request['input']
        fence = self.fence
        require(fence is not None and identifier(fence.evidence_ref), 'FENCE_REQUIRED')
        require((fence.account_id, fence.region, fence.incident_id, fence.attempt_id, fence.lease_epoch,
                 fence.source_instance_id, fence.source_root_volume_id, fence.data_volume_id,
                 fence.candidate_instance_id, fence.writer_generation) ==
                (binding.account_id, binding.region, request['incidentId'], request['attemptId'], request['leaseEpoch'],
                 source.instance_id, source.root_volume_id, source.data_volume_id, inputs['instanceId'],
                 request['activeGeneration']) and fence.original_delete_on_termination is False and
                fence.source_reentry_excluded is True and
                epoch(source.created_at) <= epoch(fence.retention_observed_at) <
                epoch(fence.termination_observed_at) <= now, 'FENCE_IDENTITY_OR_RETENTION_INVALID')

    def verify_host_config(self, inputs):
        binding, handoff = self.deployment, self.tls
        require(handoff is not None and identifier(handoff.evidence_ref) and
                (handoff.instance_id, handoff.volume_id, handoff.ca_der_sha256) ==
                (inputs['instanceId'], inputs['volumeId'], binding.ca_der_sha256), 'TLS_HANDOFF_REQUIRED')
        body = self.public_backup_config.encode()
        require(0 < len(body) <= 4096 and hashlib.sha256(body).hexdigest() == binding.config_sha256,
                'PUBLIC_SQL_CONFIG_HASH_MISMATCH')
        config = json.loads(body)
        public = {'Database': 'demodb', 'StagingDirectory': '/var/opt/mssql/backup/v2',
                  'RestoreDirectory': '/var/opt/mssql/backup/v2-restores'}
        patterns = {'Bucket': r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]',
                    'Prefix': r'[a-z0-9][a-z0-9/_-]{1,120}',
                    'ExpectedEc2RoleName': r'[A-Za-z0-9+=,.@_-]{1,64}'}
        for name in ('BackupKeyArn', 'TextKeyArn'):
            patterns[name] = f'arn:aws:kms:{binding.region}:{binding.account_id}:key/[a-f0-9-]+'
        require(isinstance(config, dict) and set(config) <= CONFIG_KEYS and
                all(config.get(key) == value for key, value in public.items()) and
                all(identifier(config.get(key), pattern) for key, pattern in patterns.items()) and
                all(type(config[key]) is int for key in config.keys() - public.keys() - patterns.keys()),
                'PUBLIC_SQL_CONFIG_INVALID')
        probe = self.probe_secret
        require(probe and set(probe) == {'secretArn', 'versionId'} and
                identifier(probe['secretArn'],
                    rf'arn:aws:secretsmanager:{binding.region}:{binding.account_id}:secret:demo/dev/db/sql-health-probe-[A-Za-z0-9]{{6}}')
                and identifier(probe['versionId'], r'[A-Za-z0-9-]{32,64}'), 'SQL_PROBE_SECRET_REFERENCE_INVALID')


class DynamoReceipts:
    """Conditional items alongside the coordinator journal in its existing table."""

    def __init__(self, client, table_arn):
        self.client = client
        self.table_arn = table_arn

    def read(self, key):
        require(identifier(key, r'sql-operation#[0-9a-f]{64}'), 'RECEIPT_NAMESPACE_INVALID')
        try:
            item = self.client.get_item(TableName=self.table_arn, Key={'writer_key': {'S': key}},
                                        ConsistentRead=True).get('Item')
            if item is None:
                return None
            row = json.loads(item['receipt']['S'])
            if (item['writer_key']['S'] != key or item['schema_version']['N'] != '1'
                    or int(item['revision']['N']) != row['revision'] or request_key(row['request']) != key):
                raise ValueError('Receipt binding changed')
            return row
        except Exception:
            raise Unavailable('RECEIPT_READ_UNCONFIRMED') from None

    def write(self, key, previous, row):
        require(identifier(key, r'sql-operation#[0-9a-f]{64}') and request_key(row['request']) == key,
                'RECEIPT_NAMESPACE_INVALID')
        if previous is None:
            condition = {'ConditionExpression': 'attribute_not_exists(writer_key)'}
        else:
            condition = {'ConditionExpression': '#revision = :previous',
                         'ExpressionAttributeNames': {'#revision': 'revision'},
                         'ExpressionAttributeValues': {':previous': {'N': str(previous)}}}
        try:
            self.client.put_item(TableName=self.table_arn,
                                 Item={'writer_key': {'S': key}, 'schema_version': {'N': '1'},
                                       'revision': {'N': str(row['revision'])}, 'receipt': {'S': canonical(row)}},
                                 **condition)
        except Exception:
            # A CAS conflict and a lost acknowledgement both require authoritative readback.
            raise Unavailable('RECEIPT_WRITE_UNCONFIRMED') from None


class RecoveryAdapter:
    def __init__(self, cloud, receipts, admit, grant, *, tls=None, clock=time.time):
        self.cloud = cloud
        self.receipts = receipts
        # admit resolves exact binding/source/evidence and checks the caller and lease.
        # grant obtains the coordinator's single-dispatch permit in this invocation.
        self.admit = admit
        self.grant = grant
        self.tls = tls
        self.clock = clock

    def save(self, row, **updates):
        changed = dict(row, **updates, revision=row['revision'] + 1)
        self.receipts.write(request_key(row['request']), row['revision'], changed)
        row.update(changed)

    @staticmethod
    def timed(row, action=None, **facts):
        """The receipt timeline with facts not yet recorded; the first value of each fact is kept."""
        timeline = row.get('timeline') or {'schemaVersion': 1, 'effects': {}}
        current = timeline if action is None else timeline['effects'].get(action, {})
        new = {key: value for key, value in facts.items() if value is not None and key not in current}
        if not new:
            return None
        if action is None:
            return dict(timeline, **new)
        return dict(timeline, effects=dict(timeline['effects'], **{action: dict(current, **new)}))

    def note(self, row, action, **facts):
        """Best-effort timeline fact outside an observation; the outcome is reported either way."""
        timeline = self.timed(row, action, **facts)
        if timeline:
            try:
                self.save(row, timeline=timeline)
            except Unavailable:
                pass

    def outcome(self, request, row, status, code, result=None):
        now = self.clock()
        reply = {key: request[key] for key in ('schemaVersion', 'operation', 'operationId', 'incidentId', 'attemptId')
                 if key in request}
        reply.update(status=status, code=code, observedAt=utc(now))
        if row:
            # A recorded result keeps its own duration however late it is read again.
            completed = (row.get('timeline') or {}).get('completedAt') if row.get('result') is not None else None
            reply.update(candidateGeneration=row['request']['candidateGeneration'], startedAt=utc(row['started']),
                         durationMs=max(0, int(((now if completed is None else completed) - row['started']) * 1000)),
                         evidenceRef=request_key(request))
            if completed is not None:
                reply['completedAt'] = utc(completed)
        if status == 'IN_PROGRESS':
            reply.update(pollAfterSeconds=5, deadlineAt=request['deadlineAt'])
        if result is not None:
            reply['result'] = result
        return reply

    def invoke(self, request):
        row = None
        try:
            validate_request(request)
            key = request_key(request)
            row = self.receipts.read(key)
            start = request['command'] == 'START'
            if row:
                original = row['request']
                require(all(request[name] == original[name] for name in REQUEST_SCOPE - {'command'}) and
                        (not start or digest(request) == row['requestSha256']), 'OPERATION_ID_CONFLICT')
                request = original
                if row.get('result') is not None:
                    return self.outcome(request, row, row['status'], row['code'], row['result'])
            else:
                require(start, 'OPERATION_NOT_RECORDED')
            if start and (row is None or not row['dispatches']):
                require(0 < epoch(request['deadlineAt']) - self.clock() <= 1800, 'OPERATION_DEADLINE_INVALID')
            if start and (row is None or epoch(request['deadlineAt']) > self.clock()):
                try:
                    admission = self.admit(request)
                except (Rejected, Unavailable):
                    raise
                except Exception:
                    raise Unavailable('AUTHORIZATION_READ_UNCONFIRMED') from None
                require(isinstance(admission, Admission), 'AUTHORIZATION_INVALID')
                admission.verify(request, self.clock())
                plan = asdict(admission)
                if row is None:
                    row = {'revision': 1, 'request': request.copy(), 'requestSha256': digest(request),
                           'admission': plan, 'started': self.clock(), 'dispatches': {}, 'observations': {}}
                    self.receipts.write(key, None, row)
                else:
                    require(plan == row['admission'], 'AUTHORIZATION_CHANGED')
            else:
                admission = Admission.decode(row['admission'])
            return self.step(request, row, admission, start and epoch(request['deadlineAt']) > self.clock())
        except Rejected as error:
            known = isinstance(request, dict) and request or {}
            conflict = str(error) == 'OPERATION_ID_CONFLICT'
            pending = row and (row['dispatches'].keys() - row['observations'].keys())
            return self.outcome(known, None if conflict else row,
                                'UNKNOWN' if pending and not conflict else 'BLOCKED', str(error))
        except Unavailable as error:
            return self.outcome(request, row, 'UNKNOWN', str(error))
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
            return self.outcome(request if isinstance(request, dict) else {}, row, 'UNKNOWN',
                                'RECOVERY_READBACK_INVALID')

    def prerequisite(self, row, operation):
        request = row['request']
        earlier = self.receipts.read(request_key(request, operation))
        require(earlier and earlier.get('status') == 'SUCCEEDED', 'PREREQUISITE_RECEIPT_REQUIRED')
        previous = earlier['request']
        admission = earlier['admission']
        require(previous['leaseEpoch'] == request['leaseEpoch'] and
                previous['activeGeneration'] == request['activeGeneration'] and
                previous['candidateGeneration'] == request['candidateGeneration'] and
                previous['bindingRef'] == request['bindingRef'] and
                admission['execution_id'] == row['admission']['execution_id'] and
                all(admission.get(key) == row['admission'].get(key)
                    for key in ('deployment', 'origin', 'snapshot', 'backup', 'initialization')) and
                earlier['result']['instanceId'] == request['input']['instanceId'], 'PREREQUISITE_RECEIPT_MISMATCH')
        return earlier['result']

    def dispatch(self, row, admission, action, params, call, *, target, metadata=None):
        request = row['request']
        require(self.clock() < epoch(request['deadlineAt']), 'OPERATION_DEADLINE_EXPIRED')
        effect = digest({'requestSha256': row['requestSha256'], 'action': action, 'params': params})
        record = {'effectSha256': effect, 'params': params, 'requestedAt': self.clock()}
        if metadata is not None:
            record['metadata'] = metadata
        self.save(row, dispatches=row['dispatches'] | {action: record})
        try:
            permit = self.grant(request, admission, action, target, effect)
        except Exception:
            raise Unavailable('DISPATCH_PERMIT_UNCONFIRMED') from None
        if permit is False:
            self.save(row, dispatches={key: value for key, value in row['dispatches'].items() if key != action})
            raise Rejected('AUTHORITY_DISPATCH_DENIED')
        if permit is not True or self.clock() >= min(epoch(request['deadlineAt']), admission.lease_expires_at):
            raise Unavailable('DISPATCH_PERMIT_OR_DEADLINE_UNCONFIRMED')
        try:
            remote_id = call(**params)
        except EffectFailed as failure:
            evidence = failure.evidence
            if metadata is not None:
                evidence = dict(evidence, recoveryPoint=metadata)
            return self.finish(row, action, failure.code, evidence, status='FAILED',
                               timing={'acknowledgedAt': self.clock()})
        except Unavailable as error:
            # No confirmation from the service: only a later readback can settle this effect.
            self.note(row, action, unconfirmedAt=self.clock(), remoteCode=getattr(error, 'remote_code', None))
            raise
        if not remote_id:
            # Nothing else to persist: an unsaved acknowledgement never turns a sent effect into UNKNOWN.
            self.note(row, action, acknowledgedAt=self.clock())
            return None
        timeline = self.timed(row, action, acknowledgedAt=self.clock())
        self.save(row, dispatches=row['dispatches'] | {action: dict(record, remoteId=remote_id)},
                  **({'timeline': timeline} if timeline else {}))

    def observed(self, row, action, result, code=None, status=None, timing=None):
        evidence = {'action': action, 'effectSha256': row['dispatches'][action]['effectSha256'],
                    'result': result}
        evidence_sha = digest(evidence)
        result = dict(result, effectSha256=evidence['effectSha256'], evidenceSha256=evidence_sha)
        terminal = {'status': status, 'code': code, 'result': result} if code else {}
        # Timing stays beside the evidence: it never changes an observation or its hash.
        timeline = self.timed(row, action, **dict(timing or {}, observedAt=self.clock())) or row.get('timeline')
        if code:
            timeline = self.timed({'timeline': timeline}, completedAt=self.clock()) or timeline
        self.save(row, observations=row['observations'] | {action: dict(evidence, evidenceSha256=evidence_sha)},
                  timeline=timeline, **terminal)
        return result

    def finish(self, row, action, code, result, *, status='SUCCEEDED', timing=None):
        result = self.observed(row, action, result, code, status, timing)
        return self.outcome(row['request'], row, status, code, result)

    def pending(self, row, action):
        request = row['request']
        if self.clock() >= epoch(request['deadlineAt']):
            return self.outcome(request, row, 'UNKNOWN' if action in row['dispatches'] else 'BLOCKED',
                                'COMMAND_RESULT_UNKNOWN' if action in row['dispatches'] else 'OPERATION_DEADLINE_EXPIRED')
        return self.outcome(request, row, 'IN_PROGRESS',
                            'AWAITING_READBACK' if action in row['dispatches'] else 'EFFECT_REQUIRES_START',
                            {'nextEffect': action})

    def step(self, request, row, admission, write):
        binding, source = admission.deployment, admission.origin
        operation = request['operation']
        self.cloud.scope(binding)
        if operation in TLS_OPERATIONS:
            return self.tls_step(row, admission, write)
        if operation == 'start_sql_backups':
            from backup_steps import step as backup_step
            return backup_step(self, row, admission, write)
        if operation in ('pause_sql_backups', 'resume_sql_backups'):
            from producer_steps import step as producer_step
            return producer_step(self, row, admission, write)
        if operation in ('apply_sql_schema', 'activate_sql_runtime'):
            from runtime_steps import step as runtime_step
            return runtime_step(self, row, admission, write)
        if operation == 'prepare_sql_instance':
            return self.launch(request, row, admission, write)
        launch = self.prerequisite(row, 'prepare_sql_instance')
        candidate = self.cloud.candidate(binding, source, launch['launchClientToken'], launch['provisioningId'],
                                         launch['instanceId'])
        require(candidate is not None and candidate['rootVolumeId'] == launch['rootVolumeId'], 'CANDIDATE_IDENTITY_CHANGED')
        if operation == 'prepare_recovery_volume':
            if admission.created_volume:
                return self.prepare_created_volume(row, admission, candidate, write)
            disk = self.original_disk(admission, candidate)
            return self.volume(row, admission, candidate, disk, {}, write)
        mount = self.prerequisite(row, 'prepare_recovery_volume')
        volume_id = request['input']['volumeId']
        require(mount['volumeId'] == volume_id and mount['sourceKind'] == admission.source_kind,
                'RECOVERY_VOLUME_RECEIPT_MISMATCH')
        evidence = {}
        upper = admission.label.upper()
        if admission.created_volume:
            args = self.volume_parameters(request, admission, candidate)
            disk = self.cloud.disk(volume_id)
            require(disk is not None, f'{upper}_VOLUME_NOT_VISIBLE')
            self.cloud.verify_created_disk(binding, source, candidate, disk, args)
            require(mount['volumeProvisioningId'] == args['ClientToken'] and
                    mount['volumeTiming']['createdAt'] == timestamp(disk['CreateTime']),
                    f'{upper}_VOLUME_RECEIPT_MISMATCH')
            evidence = {key: mount[key] for key in CREATED_VOLUME_EVIDENCE}
        else:
            disk = self.original_disk(admission, candidate)
        require(self.cloud.attachment(disk, candidate) == 'attached', 'RECOVERY_ATTACHMENT_REQUIRED')
        readback = None
        if (admission.backup and write and 'recover-backup-database' not in row['dispatches'] and
                self.clock() < epoch(request['deadlineAt'])):
            # The exact versions must still be current immediately before the host downloads them.
            try:
                readback = self.cloud.confirm_backup(admission, self.clock())
            except Rejected as error:
                return self.outcome(request, row, 'BLOCKED', str(error), dict(evidence, volumeId=volume_id))
        return self.host(row, admission, candidate, volume_id, evidence, 'recover-database', write, readback)

    def tls_step(self, row, admission, write):
        from tls_steps import step
        require(self.tls is not None, 'TLS_TRANSPORT_NOT_CONFIGURED')
        return step(self, row, admission, write)

    def original_disk(self, admission, candidate):
        self.cloud.fenced_source(admission.deployment, admission.origin)
        return self.cloud.original(admission.deployment, admission.origin, candidate)

    def launch(self, request, row, admission, write):
        binding, source = admission.deployment, admission.origin
        action = 'launch-sql-candidate'
        self.cloud.launch_contract(binding)
        token = launch_token(request, admission)
        provisioning_id = request['attemptId']
        dispatched = row['dispatches'].get(action)
        candidate = (self.cloud.candidate(binding, source, token, provisioning_id, dispatched.get('remoteId'))
                     if dispatched else None)
        if candidate is not None:
            require(not candidate['dataMappings'], 'CANDIDATE_ALREADY_HAS_DATA')
            if self.cloud.online(candidate['instanceId']):
                # Observed when SSM reports Online; EC2 reports its own launch time.
                return self.finish(row, action, 'SQL_INSTANCE_PREPARED',
                                   {key: value for key, value in candidate.items() if key != 'dataMappings'},
                                   timing={'confirmed': {'launchTime': candidate['launchTime']}})
            self.note(row, action, runningObservedAt=self.clock())
        elif dispatched is None and write:
            terminal = self.dispatch(row, admission, action, self.cloud.launch_input(binding, token, provisioning_id),
                                     self.cloud.launch, target=launch_target(admission, token, provisioning_id))
            if terminal is not None:
                return terminal
        return self.pending(row, action)

    def volume_parameters(self, request, admission, candidate):
        # The prepare and recover operations reconstruct the same immutable create input.
        binding = admission.deployment
        if admission.initialization:
            token = digest({'slot': request_key(request, 'prepare_recovery_volume'),
                            'candidate': candidate['launchClientToken'], 'zone': binding.availability_zone_id,
                            'initialization': asdict(admission.initialization), 'kms': binding.data_key_arn,
                            'size': binding.data_volume_size_gib})
            return self.cloud.empty_volume_input(admission, candidate, token)
        kind = 'snapshot' if admission.snapshot else 'backup'
        token = digest({'slot': request_key(request, 'prepare_recovery_volume'),
                        'candidate': candidate['launchClientToken'], 'zone': binding.availability_zone_id,
                        kind: asdict(admission.snapshot or admission.backup), 'origin': asdict(admission.origin),
                        'kms': binding.data_key_arn} | ({} if admission.snapshot else
                                                        {'size': binding.data_volume_size_gib}))
        if admission.snapshot:
            return self.cloud.snapshot_volume_input(admission, candidate, token)
        return self.cloud.backup_volume_input(admission, candidate, token)

    def confirm_point(self, admission):
        if admission.snapshot:
            return self.cloud.confirm_snapshot(admission, self.clock())
        if admission.backup:
            return self.cloud.confirm_backup(admission, self.clock())
        # A new database has no recovery point; A's commissioning decision is its provenance.
        point = admission.initialization
        return {'sourceKind': EMPTY_DATABASE, 'sourceRef': point.source_ref, 'decisionRef': point.decision_ref}

    def host_source(self, row, admission, candidate, volume_id):
        if not (admission.backup or admission.initialization):
            return {'kind': admission.source_kind}
        token = self.volume_parameters(row['request'], admission, candidate)['ClientToken']
        # The storage helper formats only this exact blank create result.
        source = {'kind': admission.source_kind, 'operationId': token,
                  'createResult': {'operationId': token, 'volumeId': volume_id, 'snapshotId': '',
                                   'encrypted': True, 'volumeType': 'gp3'}}
        if admission.backup:
            source.update(manifestKey=admission.backup.manifest_key, manifestVersion=admission.backup.manifest_version)
        return source

    def progress(self, row, code, action, next_effect):
        evidence = row['observations'][action]
        result = dict(evidence['result'], evidenceSha256=evidence['evidenceSha256'],
                      effectSha256=evidence['effectSha256'], nextEffect=next_effect)
        return self.outcome(row['request'], row, 'IN_PROGRESS', code, result)

    def prepare_created_volume(self, row, admission, candidate, write):
        request = row['request']
        binding, source = admission.deployment, admission.origin
        label, upper = admission.label, admission.label.upper()
        action, next_effect = f'create-{label}-volume', f'attach-{label}-volume'
        params = self.volume_parameters(request, admission, candidate)
        dispatched = row['dispatches'].get(action)
        disk = self.cloud.find_created_disk(params, dispatched)
        if dispatched is None:
            require(disk is None and not candidate['dataMappings'], f'UNRECORDED_{upper}_VOLUME')
            if write:
                point = self.confirm_point(admission)
                target = candidate_target(candidate, None)
                del target['dataVolumeId']
                target['volumeProvisioningId'] = params['ClientToken']
                if admission.snapshot:
                    self.cloud.require_standard_initialization(binding, admission.snapshot.snapshot_id)
                    target.update(sourceVolumeId=source.data_volume_id, snapshotId=params['SnapshotId'])
                elif admission.initialization:
                    target['initializationRef'] = admission.initialization.source_ref
                else:
                    target.update(sourceVolumeId=admission.backup.writer_data_volume_id,
                                  sourceGeneration=admission.backup.writer_generation,
                                  manifestKey=admission.backup.manifest_key,
                                  manifestVersion=admission.backup.manifest_version)
                terminal = self.dispatch(row, admission, action, params, self.cloud.create_volume,
                                         target=target, metadata=point)
                if terminal is not None:
                    return terminal
            return self.pending(row, action)
        require(dispatched['params'] == params, f'{upper}_CREATE_PARAMETERS_CHANGED')
        observed = row['observations'].get(action)
        if disk is None:
            require(observed is None, f'{upper}_VOLUME_READBACK_LOST')
            return self.pending(row, action)
        self.cloud.verify_created_disk(binding, source, candidate, disk, params,
                                       requested_at=dispatched['requestedAt'], now=self.clock())
        volume_id = disk['VolumeId']
        created = {'confirmed': {'createTime': timestamp(disk['CreateTime'])}}
        if disk['State'] == 'error' and observed is None:
            return self.finish(row, action, f'{upper}_VOLUME_CREATION_ERROR',
                               {'instanceId': candidate['instanceId'], 'volumeId': volume_id,
                                'volumeProvisioningId': params['ClientToken'],
                                'volumeState': 'error', 'recoveryPoint': dispatched['metadata']}, status='FAILED',
                               timing=created)
        if observed is None:
            if disk['State'] == 'creating':
                require(disk.get('Attachments') == [] and not candidate['dataMappings'], f'{upper}_VOLUME_STATE_MISMATCH')
                return self.pending(row, action)
            require(self.cloud.attachment(disk, candidate) == 'available', f'{upper}_VOLUME_NOT_AVAILABLE')
            self.observed(row, action, {'instanceId': candidate['instanceId'], 'volumeId': volume_id,
                'availabilityZoneId': binding.availability_zone_id, 'recoveryPoint': dispatched['metadata'],
                'volumeProvisioningId': params['ClientToken'],
                'volumeTiming': {'createDispatchedAt': utc(dispatched['requestedAt']),
                                 'createdAt': timestamp(disk['CreateTime']),
                                 'availableObservedAt': utc(self.clock())}}, timing=created)
            return self.progress(row, f'{upper}_VOLUME_VERIFIED', action, next_effect)
        evidence = observed['result']
        require(evidence['volumeId'] == volume_id and disk['State'] in ('available', 'in-use'),
                f'{upper}_VOLUME_READBACK_CHANGED')
        if not write and next_effect not in row['dispatches'] and self.clock() < epoch(request['deadlineAt']):
            return self.progress(row, f'{upper}_VOLUME_VERIFIED', action, next_effect)
        context = {key: evidence[key] for key in CREATED_VOLUME_EVIDENCE}
        return self.volume(row, admission, candidate, disk, context, write)

    def volume(self, row, admission, candidate, disk, context, write):
        created = admission.created_volume
        label = admission.label
        action, next_effect = f'attach-{label}-volume', f'mount-{label}-volume'
        code = f'{label.upper()}_ATTACHMENT_VERIFIED'
        volume_id = disk['VolumeId']
        volume = self.cloud.attachment(disk, candidate)
        if volume == 'available':
            require(action not in row['observations'], 'RECOVERY_ATTACHMENT_CHANGED')
            if action not in row['dispatches'] and write:
                readback = None
                if created:
                    try:
                        readback = self.confirm_point(admission)
                    except Rejected as error:
                        return self.outcome(row['request'], row, 'BLOCKED', str(error),
                                            dict(context, volumeId=volume_id, volumeState='available'))
                args = {'InstanceId': candidate['instanceId'], 'VolumeId': volume_id, 'Device': DATA_DEVICE}
                terminal = self.dispatch(row, admission, action, args, self.cloud.attach,
                                         target=candidate_target(candidate, volume_id), metadata=readback)
                if terminal is not None:
                    return terminal
            return self.pending(row, action)
        require(action in row['dispatches'], 'UNRECORDED_ATTACHMENT')
        if volume != 'attached':
            require(action not in row['observations'], 'RECOVERY_ATTACHMENT_CHANGED')
            return self.pending(row, action)
        if action not in row['observations']:
            result = {'instanceId': candidate['instanceId'], 'volumeId': volume_id,
                      'availabilityZoneId': candidate['availabilityZoneId'], 'device': DATA_DEVICE,
                      'deleteOnTermination': False}
            if created:
                dispatch = row['dispatches'][action]
                result['recoveryPoint'] = dispatch['metadata']
                result['volumeProvisioningId'] = context['volumeProvisioningId']
                result['volumeTiming'] = dict(context['volumeTiming'], attachDispatchedAt=utc(dispatch['requestedAt']),
                                              attachedObservedAt=utc(self.clock()))
            attached = confirmed_time(disk['Attachments'][0].get('AttachTime'))
            self.observed(row, action, result, timing={'confirmed': {'attachTime': attached}} if attached else None)
            return self.progress(row, code, action, next_effect)
        if (not write and next_effect not in row['dispatches'] and
                self.clock() < epoch(row['request']['deadlineAt'])):
            return self.progress(row, code, action, next_effect)
        if created:
            context = {key: row['observations'][action]['result'][key] for key in CREATED_VOLUME_EVIDENCE}
        return self.host(row, admission, candidate, volume_id, context, 'prepare-storage', write)

    def host(self, row, admission, candidate, volume_id, context, command, write, readback=None):
        source_kind = admission.source_kind
        label = admission.label
        mount = command == 'prepare-storage'
        action = f'mount-{label}-volume' if mount else f'recover-{label}-database'
        success = 'VOLUME_MOUNTED' if mount else 'SQL_DATABASE_VERIFIED'
        # Only a restore has typed host failures that prove no SQL RESTORE ran.
        failures = RESTORE_FAILURES if admission.backup and not mount else ()
        dispatched = row['dispatches'].get(action)
        request = row['request']
        if dispatched:
            receipt = self.cloud.command_result(dispatched, candidate['instanceId'], request['attemptId'],
                                                volume_id, source_kind, success, failures)
            if receipt is not None:
                failure = receipt.pop('failure', None)
                timing = host_timing(receipt.pop('hostTimings', None), receipt)
                result = {'instanceId': candidate['instanceId'], 'volumeId': volume_id,
                          'availabilityZoneId': candidate['availabilityZoneId'], 'sourceKind': source_kind,
                          'deleteOnTermination': False, 'mountPath': '/var/opt/mssql/app-data',
                          **receipt, **context}
                if dispatched.get('metadata') is not None:
                    result['recoveryPoint'] = dispatched['metadata']
                if admission.created_volume:
                    result['ssmDispatchedAt'] = utc(dispatched['requestedAt'])
                    result['sqlIntegrity'] = 'PENDING' if mount else 'CHECKDB_PASSED'
                if admission.snapshot:
                    # A snapshot volume hydrates lazily; AWS reports progress only while initialization runs.
                    sample = self.cloud.hydration(volume_id, candidate['availabilityZoneId'], self.clock())
                    result['volumeInitialization'] = {key: sample[key] for key in ('mode', 'progressPercent', 'observedAt')}
                    timing['hydration'] = sample
                if failures:
                    result['contentVerification'] = 'HOST_SHA256_AND_VERIFYONLY' if failure is None else 'REJECTED'
                if failure is not None:
                    result['sqlIntegrity'] = 'NOT_RESTORED'
                    return self.finish(row, action, failure, result, status='FAILED', timing=timing)
                return self.finish(row, action, success, result, timing=timing)
        elif write and self.cloud.online(candidate['instanceId']):
            params = self.cloud.command_input(admission, request, candidate['instanceId'], volume_id, command,
                                              int(epoch(request['deadlineAt'])), self.clock(), row['requestSha256'],
                                              self.host_source(row, admission, candidate, volume_id))
            terminal = self.dispatch(row, admission, action, params, self.cloud.send,
                                     target=candidate_target(candidate, volume_id), metadata=readback)
            if terminal is not None:
                return terminal
        return self.pending(row, action)
