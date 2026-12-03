"""The DEV SQL X.509 profile. ASN.1 construction and cryptography use established libraries."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

from asn1crypto import algos, core, keys
from asn1crypto import x509 as asn
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

HOST = 'sql.demo.internal'
ROOT_NAME = 'Terragrunt Demo DEV SQL KMS Root'
ALGORITHM = 'RSASSA_PKCS1_V1_5_SHA_256'
ASN_ALGORITHM = 'sha256_rsa'


class Refused(ValueError):
    pass


def require(value, code):
    if not value:
        raise Refused(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def encode(value):
    return base64.b64encode(value).decode()


def decode(value, max_bytes=8192):
    require(isinstance(value, str) and 0 < len(value) <= 4 * ((max_bytes + 2) // 3), 'INVALID_ENCODED_X509')
    try:
        result = base64.b64decode(value, validate=True)
    except ValueError:
        raise Refused('INVALID_ENCODED_X509') from None
    require(len(result) <= max_bytes and encode(result) == value, 'INVALID_ENCODED_X509')
    return result


def instant(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value),
            'INVALID_UTC_TIMESTAMP')
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def utc(value):
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def spki(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class KmsSigner:
    def __init__(self, kms, arn):
        require(isinstance(arn, str) and re.fullmatch(
            r'arn:aws:kms:us-east-1:[0-9]{12}:key/[0-9a-f-]{36}', arn), 'EXACT_CA_KEY_ARN_REQUIRED')
        self.kms, self.arn = kms, arn

    def public_key(self):
        key = self.kms.describe_key(KeyId=self.arn)['KeyMetadata']
        require(key['Arn'] == self.arn and key['Origin'] == 'AWS_KMS' and key['KeyState'] == 'Enabled' and
                key['KeySpec'] == 'RSA_3072' and key['KeyUsage'] == 'SIGN_VERIFY', 'INVALID_CA_KMS_KEY')
        response = self.kms.get_public_key(KeyId=self.arn)
        require(response['KeyId'] == self.arn and response['KeySpec'] == 'RSA_3072' and
                response['KeyUsage'] == 'SIGN_VERIFY' and ALGORITHM in response['SigningAlgorithms'],
                'INVALID_CA_KMS_PUBLIC_KEY')
        public = serialization.load_der_public_key(response['PublicKey'])
        require(isinstance(public, rsa.RSAPublicKey) and public.key_size == 3072, 'INVALID_CA_KMS_PUBLIC_KEY')
        return public

    def sign_digest(self, message_digest):
        result = self.kms.sign(KeyId=self.arn, Message=message_digest, MessageType='DIGEST', SigningAlgorithm=ALGORITHM)
        require(result['KeyId'] == self.arn and result['SigningAlgorithm'] == ALGORITHM, 'KMS_SIGN_RESPONSE_MISMATCH')
        return result['Signature']


def common_name(name):
    return asn.Name.build({'common_name': name})


def asn_time(value):
    return asn.Time({'utc_time': core.UTCTime(value)} if 1950 <= value.year < 2050
                    else {'general_time': core.GeneralizedTime(value)})


def certificate_tbs(public, issuer, subject, serial, start, end, *, ca, parent_key):
    subject_identifier = x509.SubjectKeyIdentifier.from_public_key(public).digest
    authority_identifier = x509.SubjectKeyIdentifier.from_public_key(parent_key).digest
    usage = {'key_cert_sign'} if ca else {'digital_signature', 'key_encipherment'}
    constraints = {'ca': ca, 'path_len_constraint': 0} if ca else {'ca': ca}
    extensions = [
        asn.Extension({'extn_id': 'basic_constraints', 'critical': True, 'extn_value': asn.BasicConstraints(constraints)}),
        asn.Extension({'extn_id': 'key_usage', 'critical': True, 'extn_value': asn.KeyUsage(usage)}),
        asn.Extension({'extn_id': 'key_identifier', 'extn_value': core.OctetString(subject_identifier)}),
        asn.Extension({'extn_id': 'authority_key_identifier', 'extn_value':
                       asn.AuthorityKeyIdentifier({'key_identifier': authority_identifier})}),
    ]
    if not ca:
        extensions += [
            asn.Extension({'extn_id': 'subject_alt_name', 'extn_value':
                           asn.GeneralNames([asn.GeneralName('dns_name', HOST)])}),
            asn.Extension({'extn_id': 'extended_key_usage', 'extn_value':
                           asn.ExtKeyUsageSyntax(['server_auth'])}),
        ]
    require(0 < serial < 2 ** 159 and start < end, 'INVALID_X509_VALIDITY')
    return asn.TbsCertificate({'version': 'v3', 'serial_number': serial,
        'signature': algos.SignedDigestAlgorithm({'algorithm': ASN_ALGORITHM}),
        'issuer': issuer, 'subject': subject, 'subject_public_key_info': keys.PublicKeyInfo.load(spki(public)),
        'validity': {'not_before': asn_time(start), 'not_after': asn_time(end)}, 'extensions': extensions}).dump()


def sign_certificate(tbs, signer, public):
    message_digest = hashlib.sha256(tbs).digest()
    signature = signer.sign_digest(message_digest)
    try:
        public.verify(signature, message_digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    except InvalidSignature:
        raise Refused('X509_SIGNATURE_INVALID') from None
    return asn.Certificate({'tbs_certificate': asn.TbsCertificate.load(tbs),
                            'signature_algorithm': {'algorithm': ASN_ALGORITHM}, 'signature_value': signature}).dump()


def root_certificate(signer, start, years=5):
    require(type(years) is int and 1 <= years <= 10, 'INVALID_CA_VALIDITY')
    try:
        end = start.replace(year=start.year + years)
    except ValueError:
        end = start.replace(year=start.year + years, day=28)
    public = signer.public_key()
    serial = (int.from_bytes(hashlib.sha256(spki(public) + utc(start).encode()).digest()[:20], 'big') >> 1) or 1
    name = common_name(ROOT_NAME)
    tbs = certificate_tbs(public, name, name, serial, start, end, ca=True, parent_key=public)
    return sign_certificate(tbs, signer, public)


def trust_manifest(root, version):
    require(isinstance(version, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', version),
            'INVALID_CA_VERSION')
    return canonical({'schema': 'SQL_TLS_TRUST_V1', 'environment': 'dev', 'hostname': HOST, 'version': version,
                      'anchors': [{'kind': 'ca', 'sha256': digest(root), 'der_base64': encode(root)}]})


def load_root(manifest, manifest_sha, signer, now):
    require(digest(manifest) == manifest_sha, 'CA_MANIFEST_HASH_MISMATCH')
    data = json.loads(manifest)
    require(set(data) == {'schema', 'environment', 'hostname', 'version', 'anchors'} and
            data['schema'] == 'SQL_TLS_TRUST_V1' and data['environment'] == 'dev' and data['hostname'] == HOST and
            len(data['anchors']) == 1, 'ONE_DEV_ROOT_REQUIRED')
    item = data['anchors'][0]
    require(set(item) == {'kind', 'sha256', 'der_base64'} and item['kind'] == 'ca', 'ONE_DEV_ROOT_REQUIRED')
    der = decode(item['der_base64'])
    require(digest(der) == item['sha256'], 'CA_CERTIFICATE_HASH_MISMATCH')
    cert = x509.load_der_x509_certificate(der)
    public = signer.public_key()
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    require(cert.subject == cert.issuer and cert.subject == x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, ROOT_NAME)])
            and spki(cert.public_key()) == spki(public) and constraints.critical and constraints.value.ca
            and constraints.value.path_length == 0 and usage.critical and usage.value.key_cert_sign
            and cert.not_valid_before_utc <= now < cert.not_valid_after_utc, 'INVALID_DEV_ROOT')
    try:
        cert.verify_directly_issued_by(cert)
    except (InvalidSignature, ValueError):
        raise Refused('INVALID_DEV_ROOT_SIGNATURE') from None
    return cert


def csr_public(csr_der):
    try:
        csr = x509.load_der_x509_csr(csr_der)
        public = csr.public_key()
        require(isinstance(public, rsa.RSAPublicKey) and public.key_size == 2048 and
                public.public_numbers().e == 65537 and csr.is_signature_valid and
                csr.signature_algorithm_oid == x509.SignatureAlgorithmOID.RSA_WITH_SHA256,
                'INVALID_SQL_CSR_SIGNATURE_OR_KEY')
        require(csr.subject == x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOST)]) and
                not csr.extensions and not csr.attributes, 'INVALID_SQL_CSR_PROFILE')
        return public
    except (TypeError, ValueError, x509.DuplicateExtension) as error:
        if isinstance(error, Refused):
            raise
        raise Refused('INVALID_SQL_CSR') from None


def leaf_tbs(public, root, serial, issued_at, days):
    require(type(days) is int and 1 <= days <= 365, 'INVALID_LEAF_VALIDITY')
    start = max(issued_at - timedelta(minutes=5), root.not_valid_before_utc)
    end = min(issued_at + timedelta(days=days), root.not_valid_after_utc)
    require(end > issued_at, 'CA_EXPIRES_BEFORE_LEAF')
    root_name = asn.Certificate.load(root.public_bytes(serialization.Encoding.DER)).subject
    return certificate_tbs(public, root_name, common_name(HOST), serial, start, end, ca=False,
                           parent_key=root.public_key())
