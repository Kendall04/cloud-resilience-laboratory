from copy import deepcopy
from datetime import datetime, timedelta, timezone
import io
import json
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from issuer import Issuer, PLUGIN
from publish_ca import publish
from sql_tls import (ALGORITHM, HOST, KmsSigner, Refused, canonical, csr_public, decode, digest,
                     encode, load_root, root_certificate, spki, trust_manifest)

NOW = datetime(2026, 11, 27, 15, tzinfo=timezone.utc)
ACCOUNT = '341936017254'
REGION = 'us-east-1'
ARN = f'arn:aws:kms:{REGION}:{ACCOUNT}:key/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
EVENT = {'authorizationRef': 'auth/dev/fixture/issue', 'commandId': 'c0000000-0000-4000-8000-000000000001'}
CANDIDATE = 'i-' + 'a' * 17
WRITER = 'i-' + 'b' * 17
VOLUME = 'vol-' + 'd' * 17


class Kms:
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def __init__(self):
        self.messages = []
        self.lose = False

    def describe_key(self, **request):
        assert request == {'KeyId': ARN}
        return {'KeyMetadata': {'Arn': ARN, 'Origin': 'AWS_KMS', 'KeyState': 'Enabled',
                                'KeySpec': 'RSA_3072', 'KeyUsage': 'SIGN_VERIFY'}}

    def get_public_key(self, **request):
        assert request == {'KeyId': ARN}
        return {'KeyId': ARN, 'KeySpec': 'RSA_3072', 'KeyUsage': 'SIGN_VERIFY',
                'PublicKey': spki(self.private.public_key()), 'SigningAlgorithms': [ALGORITHM]}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        assert (KeyId, MessageType, SigningAlgorithm) == (ARN, 'DIGEST', ALGORITHM) and len(Message) == 32
        self.messages.append(Message)
        signature = self.private.sign(Message, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        if self.lose:
            raise TimeoutError()
        return {'KeyId': ARN, 'SigningAlgorithm': ALGORITHM, 'Signature': signature}


class Table:
    def __init__(self, auth):
        self.authorization = auth
        self.rows = {}
        scope = auth['scope']
        effect = digest(canonical({'requestSha256': auth['requestSha256'], 'action': 'issue-sql-certificate',
                                   'params': EVENT}))
        target = {'instance_id': scope['instanceId'], 'data_volume_id': scope['volumeId'],
                  'provisioning_id': scope['provisioningId']}
        self.registry = {'authority_version': 7, 'generation': 3,
                         'lease': {'token': {'execution_id': 'execution', 'version': 7}, 'expires_at': NOW.timestamp()+600},
                         'pending': {'action': 'issue-sql-certificate', 'writer_generation': 3,
                                     'request_sha256': effect, 'target': target},
                         'writer': {'instance_id': WRITER, 'data_volume_id': VOLUME, 'provisioning_id': 'initial'}}

    def auth(self, ref):
        assert ref == EVENT['authorizationRef']
        return deepcopy(self.authorization)

    def writer(self):
        return deepcopy(self.registry)

    def receipt(self, key):
        return deepcopy(self.rows.get(key))

    def write(self, key, value, *, settle=False):
        assert (key in self.rows) == settle
        self.rows[key] = deepcopy(value)
        return value


class Ssm:
    def __init__(self, auth, csr):
        scope = auth['scope']
        command_id = EVENT['commandId']
        self.command = {'CommandId': command_id, 'DocumentName': auth['documentName'], 'DocumentVersion': '3',
                        'InstanceIds': [scope['instanceId']], 'Comment': 'sql-tls-csr:' + auth['requestSha256'],
                        'Parameters': {'Action': ['prepare-csr'], 'BindingBase64': [encode(canonical(scope))],
                                       'ArtifactBase64': ['-']}}
        self.invocation = {'CommandId': command_id, 'InstanceId': scope['instanceId'], 'Status': 'Success',
            'ResponseCode': 0, 'DocumentName': auth['documentName'], 'DocumentVersion': '3', 'PluginName': PLUGIN,
            'StandardOutputContent': json.dumps({'status': 'CSR_PREPARED', 'bindingSha256': digest(canonical(scope)),
                                                 'csrDer': encode(csr), 'csrSha256': digest(csr)})}

    def list_commands(self, **args):
        assert args == {'CommandId': EVENT['commandId']}
        return {'Commands': [self.command]}

    def get_command_invocation(self, **args):
        assert args == {'CommandId': EVENT['commandId'], 'InstanceId': self.invocation['InstanceId'], 'PluginName': PLUGIN}
        return self.invocation


class IssuanceTests(unittest.TestCase):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    @classmethod
    def csr(cls, hostname=HOST, *, alt=False, key=None):
        builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, hostname)]))
        if alt:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName('other.invalid')]), critical=False)
        return builder.sign(key or cls.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def setUp(self):
        self.kms = Kms()
        self.signer = KmsSigner(self.kms, ARN)
        self.root = root_certificate(self.signer, NOW - timedelta(days=1))
        self.manifest = trust_manifest(self.root, 'dev-public')
        scope = {'accountId': ACCOUNT, 'region': REGION, 'instanceId': CANDIDATE, 'volumeId': VOLUME,
                 'provisioningId': 'attempt', 'imageId': 'ami-' + 'e'*17, 'operationId': 'operation.tls',
                 'generation': 4, 'caDerSha256': digest(self.root), 'deadlineEpoch': int(NOW.timestamp())+500,
                 'mode': 'RECOVER', 'renewBeforeDays': 30}
        auth = {'schemaVersion': 1, 'authorizationRef': EVENT['authorizationRef'], 'scope': scope,
                'operation': 'provision_sql_tls', 'executionId': 'execution', 'leaseEpoch': 7, 'activeGeneration': 3,
                'requestSha256': 'b'*64, 'documentName': 'demo-dev-sql-tls', 'documentVersion': '3'}
        self.table, self.ssm = Table(auth), Ssm(auth, self.csr())
        self.service = Issuer(self.table, self.ssm, self.signer, self.manifest, digest(self.manifest), ACCOUNT, REGION,
                              clock=lambda: NOW)

    def test_root_is_reproducible_and_leaf_profile_verifies(self):
        self.assertEqual(self.root, root_certificate(self.signer, NOW - timedelta(days=1)))
        root = load_root(self.manifest, digest(self.manifest), self.signer, NOW)
        self.assertEqual(2031, root.not_valid_after_utc.year)
        result = self.service.issue(EVENT)
        leaf = x509.load_der_x509_certificate(decode(self.table.rows[result['evidenceRef']]['certificateDer']))
        leaf.verify_directly_issued_by(root)
        self.assertEqual(spki(leaf.public_key()), spki(self.key.public_key()))
        self.assertEqual([HOST], leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
        self.assertEqual([x509.ExtendedKeyUsageOID.SERVER_AUTH],
                         list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value))
        self.assertFalse(leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual(NOW - timedelta(minutes=5), leaf.not_valid_before_utc)
        self.assertEqual(NOW + timedelta(days=90), leaf.not_valid_after_utc)
        calls = len(self.kms.messages)
        self.assertEqual(result, self.service.issue(EVENT))
        self.assertEqual(calls, len(self.kms.messages))

    def test_lost_signature_response_reuses_exact_tbs(self):
        self.kms.lose = True
        with self.assertRaises(TimeoutError):
            self.service.issue(EVENT)
        pending, = self.table.rows.values()
        self.assertNotIn('certificateDer', pending)
        self.kms.lose = False
        result = self.service.issue(EVENT)
        self.assertEqual(self.kms.messages[-1], self.kms.messages[-2])
        self.assertEqual(pending['tbsSha256'], self.table.rows[result['evidenceRef']]['tbsSha256'])

    def test_bad_csr_signature_extensions_subject_and_key_are_refused(self):
        original = self.csr()
        for candidate in (self.csr('other.invalid'), self.csr(alt=True), original[:-1] + bytes([original[-1] ^ 1]),
                          self.csr(key=rsa.generate_private_key(public_exponent=65537, key_size=3072)), b'bad'):
            with self.subTest(length=len(candidate)), self.assertRaises(Refused):
                csr_public(candidate)

    def test_expired_authorization_wrong_generation_target_and_ssm_version_are_blocked(self):
        baseline = deepcopy(self.table.authorization)
        self.table.authorization['scope']['deadlineEpoch'] = int(NOW.timestamp())
        with self.assertRaisesRegex(Refused, 'EXPIRED'):
            self.service.issue(EVENT)
        self.table.authorization = baseline
        self.table.registry['pending']['target']['instance_id'] = WRITER
        with self.assertRaisesRegex(Refused, 'TARGET_MISMATCH'):
            self.service.issue(EVENT)
        self.table.registry['pending']['target']['instance_id'] = CANDIDATE
        self.table.registry['generation'] = 4
        with self.assertRaisesRegex(Refused, 'LEASE_OR_DISPATCH_MISMATCH'):
            self.service.issue(EVENT)
        self.table.registry['generation'] = 3
        self.ssm.command['DocumentVersion'] = '99'
        with self.assertRaisesRegex(Refused, 'COMMAND_SCOPE_MISMATCH'):
            self.service.issue(EVENT)
        self.assertEqual(1, len(self.kms.messages))

    def test_publication_recovers_lost_write_and_rejects_replacement(self):
        class S3:
            stored = None
            def get_bucket_versioning(self, **_):
                return {'Status': 'Enabled'}
            def put_object(self, **args):
                assert (args['IfNoneMatch'], args['ServerSideEncryption']) == ('*', 'AES256')
                if self.stored is None:
                    self.stored = args['Body']
                raise TimeoutError()
            def get_object(self, **_):
                return {'Body': io.BytesIO(self.stored), 'VersionId': 'version-exact', 'ServerSideEncryption': 'AES256'}
        s3 = S3()
        self.assertEqual('version-exact', publish(s3, 'bucket', 'sql-trust/dev/root.json', ACCOUNT, self.manifest))
        with self.assertRaisesRegex(Refused, 'PUBLICATION_CONFLICT'):
            publish(s3, 'bucket', 'sql-trust/dev/root.json', ACCOUNT, b'replacement')


if __name__ == '__main__':
    unittest.main()
