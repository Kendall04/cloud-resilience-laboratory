"""Approved schema and runtime-login effects on a verified SQL host, one permitted SSM command each."""

import json
import re

from recovery_adapter import candidate_target, canonical, epoch, host_timing
from recovery_aws import COMMAND_STEP, Rejected, b64, host_timings, require, timings

# The demo-api EF migrations and their idempotent script, operations/sql-backup/demodb-schema.sql.
MIGRATIONS = ['20251123201248_InitialMigration', '20260305033500_ExpandCipherTextColumn']
APPROVED_SCHEMA_SHA256 = '104c5cedd76fe923684d76f8c411e599c452a8aa3eff78815a082c79dd7811bd'
RUNTIME_LOGIN = 'recovery_app'
# Host rejections raised before any SQL change. Every other host failure stays UNKNOWN.
SCHEMA_FAILURES = ('SCHEMA_TARGET_NOT_EMPTY',)
ACTIVATION_FAILURES = ('RUNTIME_SECRET_UNAVAILABLE', 'RUNTIME_SECRET_INVALID', 'RUNTIME_PRINCIPAL_NOT_MINIMAL',
                       'MIGRATOR_LOGIN_ENABLED', 'APPROVED_SCHEMA_REQUIRED', 'APPLICATION_SESSIONS_ACTIVE',
                       'DATABASE_NOT_WRITABLE')
# Operation: adapter effect, host action, success code, typed failures, SSM comment prefix.
OPERATIONS = {
    'apply_sql_schema': ('apply-sql-schema', 'apply-schema', 'SQL_SCHEMA_APPLIED', SCHEMA_FAILURES, 'sql-schema:'),
    'activate_sql_runtime': ('activate-sql-runtime', 'activate-runtime', 'SQL_RUNTIME_ACTIVATED', ACTIVATION_FAILURES,
                             'sql-runtime:')}
UTC_SECOND = r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'


def writer_target(source):
    return {'instanceId': source.instance_id, 'rootVolumeId': source.root_volume_id,
            'provisioningId': source.provisioning_id, 'dataVolumeId': source.data_volume_id,
            'availabilityZone': source.availability_zone, 'availabilityZoneId': source.availability_zone_id}


def verified_candidate(adapter, row, admission):
    """This attempt's candidate with its mounted volume, installed TLS pair and verified database, still isolated."""
    request, binding = row['request'], admission.deployment
    launch = adapter.prerequisite(row, 'prepare_sql_instance')
    mount, tls, database = (adapter.prerequisite(row, operation) for operation in
                            ('prepare_recovery_volume', 'provision_sql_tls', 'recover_database'))
    volume_id = request['input']['volumeId']
    require(all(receipt['volumeId'] == volume_id for receipt in (mount, tls, database)) and
            tls['caDerSha256'] == binding.ca_der_sha256, 'CANDIDATE_RECEIPT_MISMATCH')
    candidate = adapter.cloud.candidate(binding, admission.origin, launch['launchClientToken'],
                                        launch['provisioningId'], launch['instanceId'])
    require(candidate is not None and candidate['rootVolumeId'] == launch['rootVolumeId'], 'CANDIDATE_IDENTITY_CHANGED')
    disk = adapter.cloud.disk(volume_id)
    require(disk is not None and adapter.cloud.attachment(disk, candidate) == 'attached', 'RECOVERY_ATTACHMENT_REQUIRED')
    return candidate_target(candidate, volume_id), {'databaseEvidenceSha256': database['evidenceSha256'],
                                                    'certificateSha256': tls['certificateSha256']}


def command_input(admission, request, target, operation, now, request_hash):
    """The host binding repeats the identity of the host's own recovery binding; it carries no secret value."""
    binding = admission.deployment
    _, action, _, _, comment = OPERATIONS[operation]
    deadline = int(epoch(request['deadlineAt']))
    require(deadline - now >= 30, 'SSM_DISPATCH_WINDOW_EXPIRED')
    host = {'schemaVersion': 1, 'operation': action, 'attemptId': target['provisioningId'],
            'accountId': binding.account_id, 'region': binding.region, 'instanceId': target['instanceId'],
            'imageId': binding.image_id, 'packageSha256': binding.package_sha256, 'configSha256': binding.config_sha256,
            'caDerSha256': binding.ca_der_sha256, 'volumeId': target['dataVolumeId'],
            'generation': request['candidateGeneration']}
    if operation == 'apply_sql_schema':
        host['schemaSha256'] = APPROVED_SCHEMA_SHA256
    else:
        host['runtimeSecret'] = admission.activation.runtime_secret
    return {'InstanceIds': [target['instanceId']], 'DocumentName': binding.document_name,
            'DocumentVersion': binding.document_version, 'DocumentHashType': 'Sha256',
            'DocumentHash': binding.document_sha256, 'Comment': comment + request_hash,
            'TimeoutSeconds': min(45, deadline - int(now)),
            'Parameters': {'Action': [action], 'BindingBase64': [b64(canonical(host))], 'ConfigBase64': ['-'],
                           'ProbeBase64': ['-'], 'DeadlineEpoch': [str(deadline)]}}


def host_result(adapter, row, admission, target):
    request = row['request']
    operation = request['operation']
    action, _, success, failures, _ = OPERATIONS[operation]
    invocation = adapter.cloud.command_invocation(row['dispatches'][action], target['instanceId'], COMMAND_STEP,
                                                  typed_failure=True)
    if invocation is None:
        return None
    failed = invocation['Status'] != 'Success'
    code = 'HOST_COMMAND_RESULT_UNKNOWN' if failed else 'SSM_HOST_RECEIPT_INVALID'
    output = invocation.get('StandardOutputContent', '')
    require(0 < len(output) <= 2048, code)
    try:
        receipt = json.loads(output)
    except ValueError:
        raise Rejected(code) from None
    require(isinstance(receipt, dict), code)
    observed = {'commandId': invocation['CommandId']} | timings(invocation)
    # An image without host timings still returns the same receipt.
    steps = receipt.pop('timings', None) if not failed else None
    observed['hostTimings'] = host_timings(steps) if steps is not None else None
    if failed:
        # Only a closed code proves that the host stopped before changing SQL.
        require(set(receipt) == {'status', 'code'} and receipt['status'] == 'FAILED' and receipt['code'] in failures,
                code)
        return dict(observed, failure=receipt['code'])
    base = {'status': success, 'instanceId': target['instanceId'], 'volumeId': target['dataVolumeId'],
            'attemptId': target['provisioningId'], 'migrations': MIGRATIONS}
    if operation == 'apply_sql_schema':
        require(receipt == dict(base, schemaSha256=APPROVED_SCHEMA_SHA256), code)
    else:
        require(set(receipt) == set(base) | {'generation', 'runtimeLogin', 'runtimeSecretVersionId', 'migratorLogin',
                                             'activatedAt'} and
                all(receipt[key] == value for key, value in base.items()) and
                receipt['generation'] == request['candidateGeneration'] and receipt['runtimeLogin'] == RUNTIME_LOGIN and
                receipt['runtimeSecretVersionId'] == admission.activation.runtime_secret['versionId'] and
                receipt['migratorLogin'] in ('ABSENT', 'DISABLED') and isinstance(receipt['activatedAt'], str) and
                re.fullmatch(UTC_SECOND, receipt['activatedAt']), code)
    return observed | {key: value for key, value in receipt.items() if key not in base or key == 'migrations'}


def step(adapter, row, admission, write):
    request = row['request']
    operation = request['operation']
    action, _, success, _, _ = OPERATIONS[operation]
    if request['mode'] == 'MAINTENANCE':
        # The confirmed writer: A's registry supplies its identity, as for the backup producer.
        target, evidence = writer_target(admission.origin), {}
    else:
        target, evidence = verified_candidate(adapter, row, admission)
    if operation == 'activate_sql_runtime':
        evidence.update(activationRef=admission.activation.evidence_ref,
                        runtimeSecret=admission.activation.runtime_secret)
        if admission.fence:
            evidence['fenceRef'] = admission.fence.evidence_ref
    dispatched = row['dispatches'].get(action)
    if dispatched:
        observed = host_result(adapter, row, admission, target)
        if observed is not None:
            failure = observed.pop('failure', None)
            timing = host_timing(observed.pop('hostTimings'), observed)
            result = {'instanceId': target['instanceId'], 'volumeId': target['dataVolumeId'],
                      'availabilityZoneId': target['availabilityZoneId'], 'generation': request['candidateGeneration'],
                      **evidence, **observed}
            return adapter.finish(row, action, failure or success, result, status='FAILED' if failure else 'SUCCEEDED',
                                  timing=timing)
    elif write and adapter.cloud.online(target['instanceId']):
        params = command_input(admission, request, target, operation, adapter.clock(), row['requestSha256'])
        terminal = adapter.dispatch(row, admission, action, params, adapter.cloud.send, target=target)
        if terminal is not None:
            return terminal
    return adapter.pending(row, action)
