"""TLS operations on the existing recovery adapter's permits and receipts."""

import base64
import hashlib
import json
import re

from recovery_adapter import canonical, digest, epoch, host_timing, identifier
from recovery_aws import Unavailable, api, b64, require, timings

PLUGIN = 'manageSqlTls'
ISSUE_PREFIX = 'sql-tls-issue#'
# The issuer signs only before the request deadline, under the live lease and this exact pending intent, and
# one invocation runs for at most its function timeout (45 s). Past the deadline plus this margin no
# certificate can still be issued for the request, so a missing receipt proves the effect was not applied.
ISSUER_SETTLE_SECONDS = 120


class TlsTransport:
    def __init__(self, lambda_client, dynamo, table_arn):
        require(lambda_client.meta.config.retries.get('total_max_attempts') == 1, 'AWS_SDK_RETRIES_MUST_BE_DISABLED')
        self.lambda_client, self.dynamo, self.table_arn = lambda_client, dynamo, table_arn

    def issue(self, arn, request):
        reply = api(self.lambda_client.invoke, FunctionName=arn, InvocationType='RequestResponse',
                    Payload=canonical(request).encode())
        require(reply['StatusCode'] == 200 and not reply.get('FunctionError'), 'TLS_ISSUER_RESULT_UNKNOWN')
        with reply['Payload'] as body:
            result = json.loads(body.read(2049))
        if result.get('status') != 'ISSUED':
            # The issuer's own code is kept for diagnosis; the effect still needs readback.
            error = Unavailable('TLS_ISSUER_RESULT_UNKNOWN')
            code = result.get('code') if isinstance(result, dict) else None
            error.remote_code = code if isinstance(code, str) and re.fullmatch(r'[A-Z0-9_]{1,96}', code) else None
            raise error
        evidence = result['evidenceRef']
        require(identifier(evidence, ISSUE_PREFIX + r'[a-f0-9]{64}'), 'TLS_ISSUER_RECEIPT_INVALID')
        return evidence.removeprefix(ISSUE_PREFIX)

    def receipt(self, key):
        item = api(self.dynamo.get_item, TableName=self.table_arn, Key={'writer_key': {'S': key}},
                   ConsistentRead=True).get('Item')
        if item is None or item['issue_status']['S'] == 'pending':
            return None
        require(item['issue_status']['S'] == 'issued' and item['writer_key']['S'] == key,
                'TLS_ISSUER_RECEIPT_INVALID')
        return json.loads(item['receipt']['S'])


def scope_for(request, admission, provisioning_id):
    binding, inputs = admission.deployment, request['input']
    return {'accountId': binding.account_id, 'region': binding.region, 'instanceId': inputs['instanceId'],
            'imageId': binding.image_id, 'volumeId': inputs['volumeId'], 'provisioningId': provisioning_id,
            'operationId': request['operationId'], 'generation': request['candidateGeneration'],
            'caDerSha256': binding.ca_der_sha256, 'deadlineEpoch': int(epoch(request['deadlineAt'])),
            'mode': request['mode'], 'renewBeforeDays': admission.tls_plan.renew_before_days}


def command_input(plan, scope, request_hash, action, now, artifact=None):
    left = scope['deadlineEpoch'] - now
    require(left >= 30, 'TLS_SSM_DISPATCH_WINDOW_EXPIRED')
    return {'InstanceIds': [scope['instanceId']], 'DocumentName': plan.document_name,
            'DocumentVersion': plan.document_version, 'DocumentHashType': 'Sha256', 'DocumentHash': plan.document_sha256,
            'Comment': ('sql-tls-csr:' if artifact is None else 'sql-tls-install:') + request_hash,
            'TimeoutSeconds': min(45, int(left)),
            'Parameters': {'Action': [action], 'BindingBase64': [b64(canonical(scope))],
                           'ArtifactBase64': [b64(canonical(artifact)) if artifact is not None else '-']}}


def host_result(adapter, row, action, scope):
    invocation = adapter.cloud.command_invocation(row['dispatches'][action], scope['instanceId'], PLUGIN)
    if invocation is None:
        return None, None, None
    payload = invocation['StandardOutputContent']
    require(0 < len(payload) <= 4096, 'TLS_HOST_RECEIPT_INVALID')
    result = json.loads(payload)
    require(result['bindingSha256'] == digest(scope), 'TLS_HOST_RECEIPT_MISMATCH')
    # The TLS receipts keep their exact fields; SSM reports the execution window.
    adapter_timing = host_timing(None, timings(invocation))
    return result, invocation['CommandId'], adapter_timing


def permit_target(adapter, row, admission):
    origin, binding = admission.origin, admission.deployment
    if row['request']['mode'] == 'MAINTENANCE':
        return {'instanceId': origin.instance_id, 'rootVolumeId': origin.root_volume_id,
                'provisioningId': origin.provisioning_id, 'dataVolumeId': origin.data_volume_id,
                'availabilityZone': origin.availability_zone, 'availabilityZoneId': origin.availability_zone_id}
    launch = adapter.prerequisite(row, 'prepare_sql_instance')
    mount = adapter.prerequisite(row, 'prepare_recovery_volume')
    require(mount['volumeId'] == row['request']['input']['volumeId'], 'TLS_MOUNT_RECEIPT_MISMATCH')
    candidate = adapter.cloud.candidate(binding, origin, launch['launchClientToken'], launch['provisioningId'],
                                        launch['instanceId'])
    require(candidate and candidate['rootVolumeId'] == launch['rootVolumeId'], 'CANDIDATE_IDENTITY_CHANGED')
    return {key: launch[key] for key in ('instanceId', 'rootVolumeId', 'provisioningId',
                                           'availabilityZone', 'availabilityZoneId')} | {'dataVolumeId': mount['volumeId']}


def step(adapter, row, admission, write):
    request = row['request']
    target = permit_target(adapter, row, admission)
    plan = admission.tls_plan
    scope = scope_for(request, admission, target['provisioningId'])
    csr_action, issue_action, install_action = 'prepare-sql-csr', 'issue-sql-certificate', 'install-sql-certificate'
    observations = row['observations']
    dispatches = row['dispatches']

    if csr_action not in observations:
        if csr_action in dispatches:
            result, command_id, timing = host_result(adapter, row, csr_action, scope)
            if result is not None:
                if result['status'] == 'TLS_RENEWAL_NOT_DUE':
                    require(request['mode'] == 'MAINTENANCE', 'TLS_CSR_RECEIPT_SCOPE_MISMATCH')
                    return adapter.finish(row, csr_action, 'TLS_RENEWAL_NOT_DUE',
                                          {'instanceId': scope['instanceId'], 'commandId': command_id}, timing=timing)
                csr = base64.b64decode(result['csrDer'], validate=True)
                require(result['status'] == 'CSR_PREPARED' and 0 < len(csr) <= 2048 and
                        hashlib.sha256(csr).hexdigest() == result['csrSha256'], 'INVALID_CSR_RECEIPT')
                adapter.observed(row, csr_action, {'commandId': command_id, 'csrSha256': result['csrSha256']},
                                 timing=timing)
                return adapter.progress(row, 'TLS_CSR_VERIFIED', csr_action, issue_action)
        elif write and adapter.cloud.online(scope['instanceId']):
            params = command_input(plan, scope, row['requestSha256'], 'prepare-csr', adapter.clock())
            adapter.dispatch(row, admission, csr_action, params, adapter.cloud.send, target=target)
        return adapter.pending(row, csr_action)

    csr = observations[csr_action]['result']
    issue_id = digest([scope['accountId'], scope['region'], scope['instanceId'],
                       scope['generation'], scope['caDerSha256'], csr['csrSha256']])
    issue_key = ISSUE_PREFIX + issue_id
    if issue_action not in observations:
        if issue_action in dispatches:
            remote = dispatches[issue_action].get('remoteId')
            require(remote is None or remote == issue_id, 'TLS_ISSUER_RECEIPT_MISMATCH')
            receipt = adapter.tls.receipt(issue_key)
            if receipt is not None:
                require(receipt['bindingSha256'] == digest(scope) and receipt['csrSha256'] == csr['csrSha256'],
                        'TLS_ISSUER_RECEIPT_MISMATCH')
                require(epoch(receipt['notAfter']) > adapter.clock(), 'TLS_CERTIFICATE_EXPIRED')
                leaf = base64.b64decode(receipt['certificateDer'], validate=True)
                adapter.observed(row, issue_action, {'issueRef': issue_key,
                                                       'certificateSha256': hashlib.sha256(leaf).hexdigest(),
                                                       'notAfter': receipt['notAfter']})
                return adapter.progress(row, 'TLS_CERTIFICATE_ISSUED', issue_action, install_action)
            if adapter.clock() >= scope['deadlineEpoch'] + ISSUER_SETTLE_SECONDS:
                # A refused or lost issuance ends here instead of keeping the writer's intent pending forever.
                return adapter.finish(row, issue_action, 'TLS_ISSUANCE_NOT_APPLIED',
                                      {'issueRef': issue_key, 'certificateIssued': False,
                                       'deadlineEpoch': scope['deadlineEpoch']}, status='FAILED')
            return adapter.pending(row, issue_action)
        if write:
            params = {'authorizationRef': request['authorizationRef'], 'commandId': csr['commandId']}

            def issue(**event):
                return adapter.tls.issue(plan.issuer_arn, event)

            adapter.dispatch(row, admission, issue_action, params, issue, target=target)
            return adapter.pending(row, issue_action)
        if adapter.clock() < scope['deadlineEpoch']:
            return adapter.progress(row, 'TLS_CSR_VERIFIED', csr_action, issue_action)
        return adapter.pending(row, issue_action)

    issued = observations[issue_action]['result']
    if install_action in dispatches:
        result, command_id, timing = host_result(adapter, row, install_action, scope)
        if result is not None:
            require(result['certificateSha256'] == issued['certificateSha256'], 'TLS_INSTALLED_CERTIFICATE_MISMATCH')
            code = result['status']
            expected = 'TLS_RENEWED' if request['mode'] == 'MAINTENANCE' else 'TLS_INSTALLED'
            require(code == expected or (expected == 'TLS_RENEWED' and code == 'TLS_ROLLED_BACK'),
                    'TLS_INSTALL_RESULT_MISMATCH')
            evidence = {'instanceId': scope['instanceId'], 'volumeId': scope['volumeId'],
                        'caDerSha256': scope['caDerSha256'], 'certificateSha256': issued['certificateSha256'],
                        'commandId': command_id, 'issuedNotAfter': issued['notAfter']}
            if code == 'TLS_ROLLED_BACK':
                active = result.get('activeCertificateSha256')
                require(identifier(active, r'[a-f0-9]{64}') and
                        active != issued['certificateSha256'], 'TLS_ROLLBACK_RECEIPT_INVALID')
                evidence['activeCertificateSha256'] = active
            return adapter.finish(row, install_action, code, evidence,
                                  status='FAILED' if code == 'TLS_ROLLED_BACK' else 'SUCCEEDED', timing=timing)
        return adapter.pending(row, install_action)
    if write and adapter.cloud.online(scope['instanceId']):
        receipt = adapter.tls.receipt(issue_key)
        require(receipt and receipt['bindingSha256'] == digest(scope) and receipt['csrSha256'] == csr['csrSha256'],
                'ISSUED_TLS_CERTIFICATE_REQUIRED')
        artifact = {key: receipt[key] for key in ('bindingSha256', 'csrSha256', 'certificateDer', 'rootDer')}
        require(hashlib.sha256(base64.b64decode(artifact['certificateDer'], validate=True)).hexdigest() ==
                issued['certificateSha256'], 'TLS_ISSUER_RECEIPT_MISMATCH')
        params = command_input(plan, scope, row['requestSha256'], 'install-tls', adapter.clock(), artifact)
        adapter.dispatch(row, admission, install_action, params, adapter.cloud.send, target=target)
        return adapter.pending(row, install_action)
    if adapter.clock() < scope['deadlineEpoch']:
        return adapter.progress(row, 'TLS_CERTIFICATE_ISSUED', issue_action, install_action)
    return adapter.pending(row, install_action)
