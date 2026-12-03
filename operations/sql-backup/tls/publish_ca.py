"""Initialize one reproducible public DEV CA manifest in a versioned S3 object."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from sql_tls import KmsSigner, digest, instant, load_root, require, root_certificate, trust_manifest


def publish(s3, bucket, key, account, body):
    address = {'Bucket': bucket, 'Key': key, 'ExpectedBucketOwner': account}
    require(key.startswith('sql-trust/dev/') and key.endswith('.json'), 'DEV_CA_PUBLICATION_SCOPE_REQUIRED')
    require(s3.get_bucket_versioning(Bucket=bucket, ExpectedBucketOwner=account).get('Status') == 'Enabled',
            'CA_BUCKET_VERSIONING_REQUIRED')
    try:
        result = s3.put_object(**address, Body=body, IfNoneMatch='*', ContentType='application/json',
                               ServerSideEncryption='AES256')
        version = result.get('VersionId')
    except Exception:
        version = None  # Resolve a conflict or lost acknowledgement by exact readback.
    observed = s3.get_object(**address, **({'VersionId': version} if version and version != 'null' else {}))
    version = observed.get('VersionId')
    with observed['Body'] as stream:
        data = stream.read(len(body) + 1)
    require(version and version != 'null' and data == body and observed.get('ServerSideEncryption') == 'AES256',
            'CA_PUBLICATION_CONFLICT_OR_UNCONFIRMED')
    return version


def main():
    import boto3
    from botocore.config import Config

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('key-arn', 'account', 'bucket', 'object-key', 'version', 'not-before'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--years', type=int, default=5)
    parser.add_argument('--manifest-output', type=Path, required=True)
    args = parser.parse_args()
    require(args.key_arn.startswith('arn:aws:kms:us-east-1:' + args.account + ':key/'), 'CA_ACCOUNT_MISMATCH')
    session = boto3.session.Session(region_name='us-east-1')
    config = Config(retries={'total_max_attempts': 1}, connect_timeout=3, read_timeout=8)
    signer = KmsSigner(session.client('kms', config=config), args.key_arn)
    now, start = datetime.now(timezone.utc), instant(args.not_before)
    require(start <= now, 'CA_NOT_BEFORE_IS_IN_FUTURE')
    root = root_certificate(signer, start, args.years)
    body = trust_manifest(root, args.version)
    sha = digest(body)
    load_root(body, sha, signer, now)
    version = publish(session.client('s3', config=config), args.bucket, args.object_key, args.account, body)
    if args.manifest_output.exists():
        require(args.manifest_output.read_bytes() == body, 'PUBLIC_CA_LOCAL_ARTIFACT_CONFLICT')
    else:
        with args.manifest_output.open('xb') as stream:
            stream.write(body)
    print(json.dumps({'objectVersion': version, 'manifestSha256': sha, 'caDerSha256': digest(root)}))


if __name__ == '__main__':
    main()
