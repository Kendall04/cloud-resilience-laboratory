"""Pause and resume the confirmed writer's backup producer around host maintenance, one SSM command each."""

import json
import re

from recovery_adapter import canonical, epoch, host_timing
from recovery_aws import COMMAND_STEP, Rejected, b64, host_timings, require, timings

# Operation: adapter effect, host action, success code, producer state after success.
OPERATIONS = {'pause_sql_backups': ('pause-sql-backups', 'pause-backups', 'BACKUPS_PAUSED', 'INHIBITED'),
              'resume_sql_backups': ('resume-sql-backups', 'resume-backups', 'BACKUPS_RESUMED', 'ENABLED')}
# A pause that could not confirm an idle producer within its bound. The producer stays inhibited and its
# timer stopped, so only a resume or another pause settles it; nothing is ever killed.
JOB_ACTIVE = 'BACKUP_JOB_ACTIVE'
LAST_JOBS = ('NOT_OBSERVED', 'REMOTE_VERIFIED_CLEANUP_VERIFIED', 'OPERATOR_RESUMED', 'FAILED_OR_UNCONFIRMED',
             'UNKNOWN', 'STARTED')


def command_input(admission, request, now, request_hash):
    binding, source = admission.deployment, admission.origin
    _, action, _, _ = OPERATIONS[request['operation']]
    deadline = int(epoch(request['deadlineAt']))
    require(deadline - now >= 30, 'SSM_DISPATCH_WINDOW_EXPIRED')
    host = {'schemaVersion': 1, 'operation': action, 'accountId': binding.account_id, 'region': binding.region,
            'instanceId': source.instance_id, 'imageId': binding.image_id, 'packageSha256': binding.package_sha256,
            'configSha256': binding.config_sha256, 'volumeId': source.data_volume_id, 'writer': admission.lineage()}
    return {'InstanceIds': [source.instance_id], 'DocumentName': binding.document_name,
            'DocumentVersion': binding.document_version, 'DocumentHashType': 'Sha256',
            'DocumentHash': binding.document_sha256, 'Comment': 'sql-producer:' + request_hash,
            'TimeoutSeconds': min(45, deadline - int(now)),
            'Parameters': {'Action': [action], 'BindingBase64': [b64(canonical(host))],
                           'ConfigBase64': ['-'], 'ProbeBase64': ['-'], 'DeadlineEpoch': [str(deadline)]}}


def host_receipt(invocation, admission, operation):
    source = admission.origin
    _, _, success, producer = OPERATIONS[operation]
    output = invocation.get('StandardOutputContent', '')
    require(0 < len(output) <= 2048, 'SSM_HOST_RECEIPT_INVALID')
    try:
        receipt = json.loads(output)
    except ValueError:
        raise Rejected('SSM_HOST_RECEIPT_INVALID') from None
    require(isinstance(receipt, dict), 'SSM_HOST_RECEIPT_INVALID')
    steps = receipt.pop('timings', None)
    identity = {'instanceId': source.instance_id, 'volumeId': source.data_volume_id, 'generation': source.generation}
    require(all(receipt.get(key) == value for key, value in identity.items()), 'SSM_HOST_RECEIPT_INVALID')
    if operation == 'pause_sql_backups' and receipt.get('status') == 'FAILED':
        require(set(receipt) == set(identity) | {'status', 'code', 'producer'} and receipt['code'] == JOB_ACTIVE and
                receipt['producer'] == 'INHIBITED', 'SSM_HOST_RECEIPT_INVALID')
    else:
        require(receipt.get('status') == success and receipt.get('producer') == producer and
                set(receipt) == set(identity) | {'status', 'producer', 'lastJob'} and
                receipt['lastJob'] in LAST_JOBS, 'SSM_HOST_RECEIPT_INVALID')
    return receipt, host_timing(host_timings(steps) if steps is not None else None, timings(invocation))


def step(adapter, row, admission, write):
    """The host settles each request once; a repeat only reports the producer's current state."""
    request, source = row['request'], admission.origin
    operation = request['operation']
    action, _, success, _ = OPERATIONS[operation]
    dispatched = row['dispatches'].get(action)
    if dispatched:
        invocation = adapter.cloud.command_invocation(dispatched, source.instance_id, COMMAND_STEP,
                                                      typed_failure=operation == 'pause_sql_backups')
        if invocation is not None:
            receipt, timing = host_receipt(invocation, admission, operation)
            result = {'instanceId': source.instance_id, 'volumeId': source.data_volume_id,
                      'generation': source.generation, 'writerLineage': admission.lineage(),
                      'producer': receipt['producer'], 'commandId': invocation['CommandId']}
            if receipt['status'] == 'FAILED':
                return adapter.finish(row, action, JOB_ACTIVE, result, status='FAILED', timing=timing)
            return adapter.finish(row, action, success, dict(result, lastJob=receipt['lastJob']), timing=timing)
    elif write and adapter.cloud.online(source.instance_id):
        target = {'instanceId': source.instance_id, 'rootVolumeId': source.root_volume_id,
                  'provisioningId': source.provisioning_id, 'dataVolumeId': source.data_volume_id,
                  'availabilityZone': source.availability_zone, 'availabilityZoneId': source.availability_zone_id}
        params = command_input(admission, request, adapter.clock(), row['requestSha256'])
        terminal = adapter.dispatch(row, admission, action, params, adapter.cloud.send, target=target)
        if terminal is not None:
            return terminal
    return adapter.pending(row, action)
