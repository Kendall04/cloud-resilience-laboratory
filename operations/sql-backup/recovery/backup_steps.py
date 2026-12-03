"""Start the backup producer on the confirmed writer and confirm its first S3 point."""

import json
import re

from recovery_adapter import canonical, epoch, host_timing
from recovery_aws import COMMAND_STEP, Rejected, b64, host_timings, require, timings

ACTION = 'start-sql-backups'


def command_input(admission, request, now, request_hash):
    binding, source = admission.deployment, admission.origin
    deadline = int(epoch(request['deadlineAt']))
    require(deadline - now >= 30, 'SSM_DISPATCH_WINDOW_EXPIRED')
    host = {'schemaVersion': 1, 'operation': 'start-backups', 'accountId': binding.account_id,
            'region': binding.region, 'instanceId': source.instance_id, 'imageId': binding.image_id,
            'packageSha256': binding.package_sha256, 'configSha256': binding.config_sha256,
            'volumeId': source.data_volume_id, 'writer': admission.lineage()}
    return {'InstanceIds': [source.instance_id], 'DocumentName': binding.document_name,
            'DocumentVersion': binding.document_version, 'DocumentHashType': 'Sha256',
            'DocumentHash': binding.document_sha256, 'Comment': 'sql-backups:' + request_hash,
            'TimeoutSeconds': min(45, deadline - int(now)),
            'Parameters': {'Action': ['start-backups'], 'BindingBase64': [b64(canonical(host))],
                           'ConfigBase64': ['-'], 'ProbeBase64': ['-'], 'DeadlineEpoch': [str(deadline)]}}


def host_receipt(invocation, admission):
    source = admission.origin
    output = invocation.get('StandardOutputContent', '')
    require(0 < len(output) <= 2048, 'SSM_HOST_RECEIPT_INVALID')
    try:
        receipt = json.loads(output)
    except ValueError:
        raise Rejected('SSM_HOST_RECEIPT_INVALID') from None
    base = {'status': 'BACKUPS_STARTED', 'instanceId': source.instance_id, 'volumeId': source.data_volume_id,
            'generation': source.generation, 'producer': 'ENABLED'}
    require(isinstance(receipt, dict) and all(receipt.get(key) == value for key, value in base.items()),
            'SSM_HOST_RECEIPT_INVALID')
    # An image without host timings still returns the same receipt.
    steps = receipt.pop('timings', None)
    if receipt.get('firstRun') == 'FAILED':
        require(set(receipt) == set(base) | {'firstRun', 'firstRunCode'} and
                re.fullmatch(r'[A-Z0-9_]{1,64}', str(receipt['firstRunCode'])), 'SSM_HOST_RECEIPT_INVALID')
    else:
        require(receipt.get('firstRun') == 'REMOTE_VERIFIED' and
                set(receipt) == set(base) | {'firstRun', 'manifestKey', 'manifestVersion'}, 'SSM_HOST_RECEIPT_INVALID')
    return receipt, host_timing(host_timings(steps) if steps is not None else None, timings(invocation))


def step(adapter, row, admission, write):
    """Producer enabled, first run reported by the host and recoverable point read from S3 stay distinct."""
    request, source = row['request'], admission.origin
    dispatched = row['dispatches'].get(ACTION)
    if dispatched:
        invocation = adapter.cloud.command_invocation(dispatched, source.instance_id, COMMAND_STEP)
        if invocation is not None:
            receipt, timing = host_receipt(invocation, admission)
            result = {'instanceId': source.instance_id, 'volumeId': source.data_volume_id,
                      'generation': source.generation, 'writerLineage': admission.lineage(),
                      'producer': 'ENABLED', 'firstRun': receipt['firstRun'], 'commandId': invocation['CommandId']}
            if receipt['firstRun'] == 'FAILED':
                # The hourly timer stays enabled; no recoverable point exists for this generation yet.
                return adapter.finish(row, ACTION, 'FIRST_BACKUP_FAILED',
                                      dict(result, firstRunCode=receipt['firstRunCode']), status='FAILED', timing=timing)
            point = adapter.cloud.confirm_first_backup(admission, receipt['manifestKey'], receipt['manifestVersion'],
                                                       adapter.clock())
            return adapter.finish(row, ACTION, 'FIRST_BACKUP_VERIFIED', dict(result, recoveryPoint=point), timing=timing)
    elif write and adapter.cloud.online(source.instance_id):
        target = {'instanceId': source.instance_id, 'rootVolumeId': source.root_volume_id,
                  'provisioningId': source.provisioning_id, 'dataVolumeId': source.data_volume_id,
                  'availabilityZone': source.availability_zone, 'availabilityZoneId': source.availability_zone_id}
        params = command_input(admission, request, adapter.clock(), row['requestSha256'])
        terminal = adapter.dispatch(row, admission, ACTION, params, adapter.cloud.send, target=target)
        if terminal is not None:
            return terminal
    return adapter.pending(row, ACTION)
