#!/usr/bin/env python3
"""Lock the reviewed SQL AMI inputs on a clean matching Ubuntu base."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

REQUIRED = {'mssql-server', 'msodbcsql18', 'mssql-tools18', 'xfsprogs', 'util-linux',
            'nvme-cli', 'python3', 'openssl', 'ca-certificates', 'libicu70',
            'libgssapi-krb5-2', 'libssl3', 'libgcc-s1', 'libstdc++6', 'zlib1g', 'awscli'}
PINS = {'sql-backup.tar', 'versions.json'}
UPLOADED_HELPERS = {'lock_inputs.py', 'package.py', 'sql_storage.py', 'bootstrap.py', 'tls_host.py'}
DEB = r'[A-Za-z0-9_.+%:~-]+\.deb'
SUMS = 'SHA256SUMS'


def digest(path):
    with path.open('rb') as stream:
        sha = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(chunk)
    return sha.hexdigest()


def payload(folder, *, builder=False):
    excluded = {SUMS} | (UPLOADED_HELPERS if builder else set())
    required = PINS if builder else {'sql-backup.tar'}
    files = {path.name: path for path in folder.iterdir() if path.name not in excluded}
    if (not all(path.is_file() and not path.is_symlink() and (name in PINS or re.fullmatch(DEB, name))
                for name, path in files.items())
            or not any(name.endswith('.deb') for name in files)
            or not required <= files.keys()):
        raise ValueError('Unexpected or missing image inputs')
    return files


def package_versions(files):
    result = {}
    for name, path in sorted(files.items()):
        if not name.endswith('.deb'):
            continue
        fields = subprocess.check_output(['dpkg-deb', '-f', str(path), 'Package', 'Version', 'Architecture'],
                                         text=True).splitlines()
        package, version, arch = (field.split(': ', 1)[1] for field in fields)
        if arch not in ('amd64', 'all') or package in result:
            raise ValueError('Duplicate or incompatible Debian package')
        result[package] = version
    return result


def validate_versions(value, base_ami, debs):
    if (set(value) != {'baseAmi', 'packages', 'ssmAgent', 'sqlBackupSourceCommit', 'bootstrapSha256', 'tlsHostSha256'}
            or value['baseAmi'] != base_ami or not re.fullmatch(r'ami-[a-f0-9]{17}', base_ami)
            or not re.fullmatch(r'[a-f0-9]{40}', value['sqlBackupSourceCommit'])
            or not all(re.fullmatch(r'[a-f0-9]{64}', value[field]) for field in ('bootstrapSha256', 'tlsHostSha256'))):
        raise ValueError('Image version lock is incomplete or incompatible')
    agent = value['ssmAgent']
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+){3}', agent) or tuple(map(int, agent.split('.'))) < (3, 3, 2746, 0):
        raise ValueError('SSM Agent 3.3.2746.0 or newer is required for ENV_VAR parameters')
    packages = value['packages']
    odbc = re.fullmatch(r'([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)-[0-9]+', packages.get('msodbcsql18', ''))
    if (not REQUIRED <= packages.keys()
            or not all(re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', name) for name in packages)
            or any(packages.get(name) != version for name, version in debs.items())
            or not {'mssql-server', 'msodbcsql18', 'mssql-tools18'} <= debs.keys()
            or not re.fullmatch(r'16\.0\.[0-9.]+-[0-9]+', packages['mssql-server'])
            or not odbc or not (18, 1, 2, 1) <= tuple(map(int, odbc.groups())) < (19, 0, 0, 0)
            or not packages['mssql-tools18'].startswith('18.')):
        raise ValueError('Debian package lock is incomplete or incompatible')


def seal(folder, base_ami, source_commit, ssm_agent):
    if any((folder / name).exists() or (folder / name).is_symlink() for name in (SUMS, 'versions.json')):
        raise ValueError('Use a fresh input directory for a new lock')
    files = payload(folder)
    debs = package_versions(files)
    packages = dict(debs)
    for name in sorted(REQUIRED - packages.keys()):
        packages[name] = subprocess.check_output(['dpkg-query', '-W', '-f=${Version}', name], text=True)
    bootstrap = Path(__file__).with_name('bootstrap.py').read_bytes().replace(b'\r\n', b'\n')
    tls_host = Path(__file__).with_name('tls_host.py').read_bytes().replace(b'\r\n', b'\n')
    value = {'baseAmi': base_ami, 'packages': packages, 'ssmAgent': ssm_agent,
             'sqlBackupSourceCommit': source_commit, 'bootstrapSha256': hashlib.sha256(bootstrap).hexdigest(),
             'tlsHostSha256': hashlib.sha256(tls_host).hexdigest()}
    validate_versions(value, base_ami, debs)
    (folder / 'versions.json').write_bytes((json.dumps(value, indent=2, sort_keys=True) + '\n').encode())
    (folder / SUMS).write_bytes(''.join(f'{digest(path)}  {name}\n'
        for name, path in sorted(payload(folder).items())).encode())
    return digest(folder / SUMS)


def verify(folder, base_ami, expected):
    sums = folder / SUMS
    if not sums.is_file() or sums.is_symlink() or digest(sums) != expected:
        raise ValueError('Image input lock hash mismatch')
    files = payload(folder, builder=True)
    actual = ''.join(f'{digest(path)}  {name}\n' for name, path in sorted(files.items()))
    if actual.encode() != sums.read_bytes():
        raise ValueError('Image input inventory or checksum mismatch')
    validate_versions(json.loads(files['versions.json'].read_text()), base_ami, package_versions(files))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    for name in ('seal', 'verify'):
        action = actions.add_parser(name)
        action.add_argument('folder', type=Path)
        action.add_argument('--base-ami', required=True)
        if name == 'seal':
            action.add_argument('--source-commit', required=True)
            action.add_argument('--ssm-agent', required=True)
        else:
            action.add_argument('--expected', required=True)
    args = parser.parse_args()
    if args.action == 'seal':
        print(seal(args.folder, args.base_ami, args.source_commit, args.ssm_agent))
    else:
        verify(args.folder, args.base_ami, args.expected)


if __name__ == '__main__':
    main()
