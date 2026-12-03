"""Private Lambda issuer. The coordinator owns authorizations and writer leases."""

from datetime import datetime, timezone
import json
import os
import re

from cryptography import x509

from sql_tls import (KmsSigner, Refused, canonical, csr_public, decode, digest, encode,
                     leaf_tbs, load_root, require, sign_certificate, spki, utc)

AUTH_PREFIX = 'sql-tls-auth#'
ISSUE_PREFIX = 'sql-tls-issue#'
PLUGIN = 'manageSqlTls'
SCOPE_FIELDS = {'accountId', 'region', 'instanceId', 'imageId', 'volumeId', 'provisioningId',
                'operationId', 'generation', 'caDerSha256', 'deadlineEpoch', 'mode', 'renewBeforeDays'}


def authorization_key(ref):
    require(isinstance(ref, str) and re.fullmatch(r'[A-Za-z0-9._:/#-]{1,200}', ref), 'INVALID_TLS_AUTHORIZATION_REF')
    return AUTH_PREFIX + digest(ref.encode())


def issue_key(scope, csr_sha):
    return ISSUE_PREFIX + digest(canonical([scope['accountId'], scope['region'], scope['instanceId'],
                                           scope['generation'], scope['caDerSha256'], csr_sha]))


class Table:
    """Reads coordinator projections; writes only conditional issuance receipts."""

    def __init__(self, dynamo, arn):
        self.client, self.arn = dynamo, arn

    def item(self, key):
        return self.client.get_item(TableName=self.arn, Key={'writer_key': {'S': key}}, ConsistentRead=True).get('Item')

    def auth(self, ref):
        item = self.item(authorization_key(ref))
        require(item and item['schema_version']['N'] == '1', 'TLS_AUTHORIZATION_REQUIRED')
        return json.loads(item['authorization']['S'])

    def lifecycle(self):
        """The coordinator's first-writer reservation, the only authority while no writer exists."""
        item = self.item('sql-lifecycle')
        if not item:
            return None
        require(item['schema_version']['N'] == '1', 'LIFECYCLE_SCHEMA_REQUIRED')
        return json.loads(item['state']['S'])

    def writer(self):
        item = self.item('sql-primary')
        if not item:
            return None
        require(item['schema_version']['N'] == '2', 'WRITER_AUTHORITY_SCHEMA_REQUIRED')
        return json.loads(item['state']['S'])

    def receipt(self, key):
        require(key.startswith(ISSUE_PREFIX), 'INVALID_ISSUE_KEY')
        item = self.item(key)
        return json.loads(item['receipt']['S']) if item else None

    def write(self, key, value, *, settle=False):
        require(key.startswith(ISSUE_PREFIX), 'INVALID_ISSUE_KEY')
        condition = {'ConditionExpression': 'attribute_not_exists(writer_key)'} if not settle else {
            'ConditionExpression': 'tbs_sha256 = :tbs AND issue_status = :pending',
            'ExpressionAttributeValues': {':tbs': {'S': value['tbsSha256']}, ':pending': {'S': 'pending'}}}
        try:
            self.client.put_item(TableName=self.arn, Item={
                'writer_key': {'S': key}, 'schema_version': {'N': '1'},
                'tbs_sha256': {'S': value['tbsSha256']}, 'issue_status': {'S': 'issued' if settle else 'pending'},
                'receipt': {'S': canonical(value).decode()}}, **condition)
        except Exception:
            # Read back both a lost acknowledgement and a competing conditional write.
            observed = self.receipt(key)
            if observed is None:
                raise
            return observed
        return value


def verify_authority(auth, ref, registry, command_id, now, account, region, lifecycle=None):
    require(auth['authorizationRef'] == ref and auth['schemaVersion'] == 1, 'TLS_AUTHORIZATION_MISMATCH')
    scope = auth['scope']
    shape = {'instanceId': r'i-[0-9a-f]{17}', 'imageId': r'ami-[0-9a-f]{17}', 'volumeId': r'vol-[0-9a-f]{17}',
             'provisioningId': r'[A-Za-z0-9._-]{1,128}', 'caDerSha256': r'[a-f0-9]{64}',
             'operationId': r'[A-Za-z0-9._:/#-]{1,200}'}
    require(set(scope) == SCOPE_FIELDS and all(isinstance(scope[key], str) and re.fullmatch(pattern, scope[key])
            for key, pattern in shape.items()) and scope['accountId'] == account and scope['region'] == region and
            type(scope['deadlineEpoch']) is int and now.timestamp() < scope['deadlineEpoch'] <= now.timestamp() + 1800
            and type(scope['generation']) is int and scope['generation'] > 0
            and re.fullmatch('[a-f0-9]{64}', auth['requestSha256'])
            and re.fullmatch('[1-9][0-9]*', auth['documentVersion']), 'TLS_AUTHORIZATION_EXPIRED_OR_INVALID')
    operation = auth['operation']
    require(operation in ('provision_sql_tls', 'renew_sql_tls'), 'TLS_OPERATION_DENIED')
    expected_effect = digest(canonical({'requestSha256': auth['requestSha256'], 'action': 'issue-sql-certificate',
                                        'params': {'authorizationRef': ref, 'commandId': command_id}}))
    if scope['mode'] == 'INITIALIZE':
        require(operation == 'provision_sql_tls' and registry is None and auth['activeGeneration'] == 0 and
                scope['generation'] == 1 and auth.get('initialReservation') is True, 'TLS_INITIAL_RESERVATION_REQUIRED')
        # Only the coordinator's live first-writer reservation, holding this exact issue intent, admits signing.
        pending = (lifecycle or {}).get('pending') or {}
        require(lifecycle is not None and lifecycle.get('status') == 'initializing' and
                lifecycle.get('step') == 'provision_sql_tls' and
                lifecycle.get('provisioningId') == scope['provisioningId'] and
                lifecycle.get('executionId') == auth['executionId'] and
                type(lifecycle.get('deadline')) is int and scope['deadlineEpoch'] <= lifecycle['deadline'] and
                now.timestamp() < lifecycle['deadline'] and pending.get('action') == 'issue-sql-certificate' and
                pending.get('effectSha256') == expected_effect and pending.get('authorizationRef') == ref and
                (pending.get('target') or {}).get('instanceId') == scope['instanceId'], 'TLS_INITIAL_RESERVATION_REQUIRED')
        return scope
    require(registry and scope['mode'] == ('MAINTENANCE' if operation == 'renew_sql_tls' else 'RECOVER'),
            'TLS_WRITER_AUTHORITY_REQUIRED')
    lease = registry['lease']
    pending = registry.get('pending')
    require(lease and lease['token'] == {'execution_id': auth['executionId'], 'version': auth['leaseEpoch']}
            and registry['authority_version'] == auth['leaseEpoch'] and now.timestamp() < lease['expires_at']
            and scope['deadlineEpoch'] <= lease['expires_at'] and registry['generation'] == auth['activeGeneration']
            and pending and pending['action'] == 'issue-sql-certificate' and
            pending['writer_generation'] == auth['activeGeneration'] and pending['request_sha256'] == expected_effect,
            'TLS_LEASE_OR_DISPATCH_MISMATCH')
    target = pending['target']
    require((target['instance_id'], target['data_volume_id'], target['provisioning_id']) ==
            (scope['instanceId'], scope['volumeId'], scope['provisioningId']), 'TLS_DISPATCH_TARGET_MISMATCH')
    writer = registry['writer']
    if operation == 'provision_sql_tls':
        require(scope['generation'] > registry['generation'] and scope['instanceId'] != writer['instance_id'],
                'TLS_CANDIDATE_GENERATION_REQUIRED')
    else:
        require(scope['generation'] == registry['generation'] and
                (scope['instanceId'], scope['volumeId'], scope['provisioningId']) ==
                (writer['instance_id'], writer['data_volume_id'], writer['provisioning_id']),
                'TLS_ACTIVE_WRITER_REQUIRED')
    return scope


def read_csr(ssm, auth, scope, command_id):
    response = ssm.list_commands(CommandId=command_id)
    require(not response.get('NextToken') and len(response['Commands']) == 1, 'TLS_CSR_COMMAND_UNCONFIRMED')
    command = response['Commands'][0]
    require(command['CommandId'] == command_id and command['DocumentName'] == auth['documentName']
            and command['DocumentVersion'] == auth['documentVersion'] and command['InstanceIds'] == [scope['instanceId']]
            and command['Comment'] == 'sql-tls-csr:' + auth['requestSha256']
            and command['Parameters'] == {'Action': ['prepare-csr'], 'BindingBase64': [encode(canonical(scope))],
                                           'ArtifactBase64': ['-']}, 'TLS_CSR_COMMAND_SCOPE_MISMATCH')
    item = ssm.get_command_invocation(CommandId=command_id, InstanceId=scope['instanceId'], PluginName=PLUGIN)
    require(item['CommandId'] == command_id and item['InstanceId'] == scope['instanceId']
            and item['DocumentName'] == auth['documentName'] and item['DocumentVersion'] == auth['documentVersion']
            and item['PluginName'] == PLUGIN and item['Status'] == 'Success' and item['ResponseCode'] == 0,
            'TLS_CSR_INVOCATION_UNCONFIRMED')
    output = item['StandardOutputContent']
    require(0 < len(output) <= 4096, 'TLS_CSR_RECEIPT_INVALID')
    result = json.loads(output)
    require(set(result) == {'status', 'bindingSha256', 'csrDer', 'csrSha256'} and result['status'] == 'CSR_PREPARED'
            and result['bindingSha256'] == digest(canonical(scope)), 'TLS_CSR_RECEIPT_SCOPE_MISMATCH')
    csr = decode(result['csrDer'], max_bytes=2048)
    require(digest(csr) == result['csrSha256'], 'TLS_CSR_HASH_MISMATCH')
    return csr


class Issuer:
    def __init__(self, table, ssm, signer, manifest, manifest_sha, account, region, *, leaf_days=90,
                 clock=lambda: datetime.now(timezone.utc)):
        self.table, self.ssm, self.signer, self.manifest, self.manifest_sha = table, ssm, signer, manifest, manifest_sha
        self.account, self.region, self.leaf_days, self.clock = account, region, leaf_days, clock

    def issue(self, event):
        require(set(event) == {'authorizationRef', 'commandId'} and isinstance(event['commandId'], str) and
                re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', event['commandId']),
                'INVALID_TLS_ISSUE_REQUEST')
        ref, command_id = event['authorizationRef'], event['commandId']
        auth = self.table.auth(ref)
        now = self.clock().replace(microsecond=0)
        scope = verify_authority(auth, ref, self.table.writer(), command_id, now, self.account, self.region,
                                 self.table.lifecycle())
        root = load_root(self.manifest, self.manifest_sha, self.signer, now)
        root_item = json.loads(self.manifest)['anchors'][0]
        require(root_item['sha256'] == scope['caDerSha256'], 'TLS_AUTHORIZED_CA_MISMATCH')
        csr = read_csr(self.ssm, auth, scope, command_id)
        public = csr_public(csr)
        csr_sha = digest(csr)
        key = issue_key(scope, csr_sha)
        identity = {'bindingSha256': digest(canonical(scope)), 'csrSha256': csr_sha}
        receipt = self.table.receipt(key)
        if receipt is None:
            tbs = leaf_tbs(public, root, x509.random_serial_number(), now, self.leaf_days)
            receipt = self.table.write(key, dict(identity, tbsDer=encode(tbs), tbsSha256=digest(tbs)))
        require(all(receipt.get(k) == v for k, v in identity.items()), 'TLS_ISSUANCE_IDENTITY_CONFLICT')
        tbs = decode(receipt['tbsDer'])
        require(digest(tbs) == receipt['tbsSha256'], 'TLS_ISSUANCE_TBS_MISMATCH')
        if 'certificateDer' not in receipt:
            # No signing after revocation between SSM verification and the durable intent.
            latest = self.table.auth(ref)
            require(latest == auth, 'TLS_AUTHORIZATION_CHANGED')
            verify_authority(latest, ref, self.table.writer(), command_id, self.clock(), self.account, self.region,
                             self.table.lifecycle())
            leaf = sign_certificate(tbs, self.signer, root.public_key())
            parsed = x509.load_der_x509_certificate(leaf)
            receipt = self.table.write(key, dict(receipt, certificateDer=encode(leaf), rootDer=root_item['der_base64'],
                                                 notAfter=utc(parsed.not_valid_after_utc)), settle=True)
        leaf = x509.load_der_x509_certificate(decode(receipt['certificateDer']))
        leaf.verify_directly_issued_by(root)
        require(leaf.tbs_certificate_bytes == tbs and spki(leaf.public_key()) == spki(public) and
                receipt['rootDer'] == root_item['der_base64'] and
                receipt['notAfter'] == utc(leaf.not_valid_after_utc) and
                leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc, 'TLS_ISSUANCE_RESULT_MISMATCH')
        return {'status': 'ISSUED', 'evidenceRef': key, **identity}


def versioned_manifest(s3, bucket, key, version, account):
    require(version and version != 'null', 'EXACT_CA_OBJECT_VERSION_REQUIRED')
    response = s3.get_object(Bucket=bucket, Key=key, VersionId=version, ExpectedBucketOwner=account)
    require(response.get('VersionId') == version and response.get('ServerSideEncryption') == 'AES256',
            'CA_OBJECT_VERSION_OR_STORAGE_MISMATCH')
    with response['Body'] as body:
        data = body.read(16385)
    require(0 < len(data) <= 16384, 'CA_OBJECT_SIZE_INVALID')
    return data


def handler(event, _context):
    import boto3
    from botocore.config import Config

    try:
        account, region = os.environ['SQL_TLS_ACCOUNT'], os.environ['AWS_REGION']
        session = boto3.session.Session(region_name=region)
        config = Config(connect_timeout=2, read_timeout=4, retries={'total_max_attempts': 1})

        def client(service):
            return session.client(service, config=config)

        manifest = versioned_manifest(client('s3'), os.environ['SQL_TLS_BUCKET'], os.environ['SQL_TLS_OBJECT_KEY'],
                                      os.environ['SQL_TLS_OBJECT_VERSION'], account)
        service = Issuer(Table(client('dynamodb'), os.environ['SQL_TLS_TABLE_ARN']), client('ssm'),
                         KmsSigner(client('kms'), os.environ['SQL_TLS_KEY_ARN']), manifest,
                         os.environ['SQL_TLS_MANIFEST_SHA256'], account, region,
                         leaf_days=int(os.environ.get('SQL_TLS_LEAF_DAYS', '90')))
        return service.issue(event)
    except Refused as error:
        return {'status': 'BLOCKED', 'code': str(error)}
    except Exception:
        return {'status': 'UNKNOWN', 'code': 'TLS_ISSUANCE_UNCONFIRMED'}
