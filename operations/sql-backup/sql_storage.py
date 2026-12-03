#!/usr/bin/env python3
"""Prepare and verify the dedicated SQL application filesystem."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import tempfile

MOUNT = Path('/var/opt/mssql/app-data')
DATA = MOUNT / 'database'
CONFIG = Path('/etc/terragrunt-demo/sql-storage')
BINDING = CONFIG / 'binding.json'
HELPER = Path('/opt/terragrunt-demo/sql-backup/sql_storage.py')
UNIT = Path('/etc/systemd/system/sql-app-data.service')
DROP_IN = Path('/etc/systemd/system/mssql-server.service.d/sql-app-data.conf')
SOURCES = ('new', 'original', 'snapshot')


class StorageError(RuntimeError):
    pass


def require(condition, code):
    if not condition:
        raise StorageError(code)


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=90, check=False)
    require(result.returncode == 0, 'STORAGE_COMMAND_FAILED')
    return result.stdout


def no_links(path):
    require(not any(item.is_symlink() for item in (path, *path.parents)), 'SQL_STORAGE_SYMLINK')


def block_device(volume_id):
    require(re.fullmatch(r'vol-[0-9a-f]{17}', volume_id), 'INVALID_EBS_VOLUME_ID')
    inventory = json.loads(command('lsblk', '--json', '--paths', '--output',
                                   'NAME,TYPE,MODEL,SERIAL,MAJ:MIN'))['blockdevices']
    matches = [disk for disk in inventory if disk['type'] == 'disk'
               and (disk.get('model') or '').strip() == 'Amazon Elastic Block Store'
               and disk.get('serial') in (volume_id, volume_id.replace('-', ''))]
    require(matches, 'EBS_DEVICE_NOT_VISIBLE')
    require(len(matches) == 1, 'EBS_DEVICE_NOT_UNIQUE')
    disk = matches[0]
    require(not disk.get('children'), 'EBS_DEVICE_HAS_PARTITIONS_OR_HOLDERS')
    device = Path(disk['name'])
    require(device.parent == Path('/dev') and re.fullmatch(r'nvme[0-9]+n[0-9]+', device.name),
            'UNEXPECTED_EBS_DEVICE_PATH')
    info = device.lstat()
    number = f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}'
    require(stat.S_ISBLK(info.st_mode) and number == disk['maj:min'], 'EBS_DEVICE_READBACK_MISMATCH')
    return device, number


def mount_records():
    records = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left, right = line.split(' - ', 1)
        fields, filesystem = left.split(), right.split()
        # mountinfo escapes whitespace and backslashes using octal.
        target = Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), fields[4]))
        records.append((target, fields[2], fields[3], fields[5].split(','), filesystem[0]))
    return records


def inspect_mount(number, *, writable=True):
    records = mount_records()
    require(any(target == Path('/') for target, *_ in records), 'ROOT_MOUNT_UNKNOWN')
    require(not any(target == Path('/') and device == number for target, device, *_ in records),
            'ROOT_EBS_DEVICE_DENIED')
    relevant = [row for row in records if row[0] == MOUNT or MOUNT in row[0].parents or row[1] == number]
    if not relevant:
        return False
    require(len(relevant) == 1, 'SQL_DATA_MOUNT_AMBIGUOUS')
    target, device, root, options, filesystem = relevant[0]
    require((target, device, root, filesystem) == (MOUNT, number, '/', 'xfs') and
            (not writable or 'rw' in options),
            'SQL_DATA_MOUNT_MISMATCH')
    return True


def owned_directory(path, uid, gid, mode):
    no_links(path)
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
            (uid, gid, mode), 'SQL_STORAGE_DIRECTORY_PERMISSIONS')


def binding():
    no_links(BINDING)
    info = BINDING.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0 and
            stat.S_IMODE(info.st_mode) == 0o644 and info.st_size <= 512, 'STORAGE_BINDING_PERMISSIONS')
    value = json.loads(BINDING.read_text())
    require(set(value) == {'volumeId', 'source', 'operationId', 'ready'} and value['source'] in SOURCES and
            type(value['ready']) is bool, 'INVALID_STORAGE_BINDING')
    return value


def put(path, contents, mode=0o644):
    no_links(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(contents)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            descriptor = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)


def filesystem(device):
    signatures = json.loads(command('wipefs', '--no-act', '--json', str(device)))['signatures']
    types = [signature['type'] for signature in signatures]
    require(types in ([], ['xfs']), 'UNEXPECTED_EBS_SIGNATURE')
    return 'xfs' if types else None


def check_new_volume(volume_id, operation_id, create_result):
    """Require the exact blank CreateVolume result admitted by the coordinator."""
    require(isinstance(operation_id, str) and re.fullmatch(r'[A-Za-z0-9._-]{1,128}', operation_id),
            'NEW_VOLUME_OPERATION_REQUIRED')
    require(isinstance(create_result, dict) and set(create_result) ==
            {'operationId', 'volumeId', 'snapshotId', 'encrypted', 'volumeType'} and
            create_result['operationId'] == operation_id and create_result['volumeId'] == volume_id and
            create_result['snapshotId'] == '' and create_result['encrypted'] is True and
            create_result['volumeType'] == 'gp3', 'BLANK_VOLUME_CREATE_RESULT_REQUIRED')


def check(value, *, require_ready=True, writable=True):
    require(value['ready'] or not require_ready, 'SQL_STORAGE_NOT_READY')
    _, number = block_device(value['volumeId'])
    require(inspect_mount(number, writable=writable), 'SQL_DATA_MOUNT_REQUIRED')
    user = pwd.getpwnam('mssql')
    owned_directory(MOUNT, 0, 0, 0o755)
    owned_directory(DATA, user.pw_uid, user.pw_gid, 0o700)


def mount_data(value):
    device, number = block_device(value['volumeId'])
    if inspect_mount(number):
        return
    require(filesystem(device) == 'xfs', 'EXISTING_XFS_REQUIRED')
    no_links(MOUNT)
    MOUNT.mkdir(mode=0, exist_ok=True)
    owned_directory(MOUNT, 0, 0, 0)
    require(not any(MOUNT.iterdir()), 'ROOT_MOUNTPOINT_NOT_EMPTY')
    command('mount', '-t', 'xfs', '-o', 'nodev,nosuid,noexec', str(device), str(MOUNT))


def install_units():
    require(Path(__file__).resolve() == HELPER, 'INSTALLED_STORAGE_HELPER_REQUIRED')
    invocation = f'/usr/bin/python3 -I -B {HELPER}'
    put(UNIT, ('[Unit]\nDescription=Mount the SQL application EBS volume\n'
               'Before=mssql-server.service\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
               f'ExecStart={invocation} mount\nTimeoutStartSec=120\n').encode())
    put(DROP_IN, ('[Unit]\nRequires=sql-app-data.service\nAfter=sql-app-data.service\n\n'
                  f'[Service]\nExecStartPre=+{invocation} verify\n').encode())
    command('systemctl', 'daemon-reload')


def prepare(volume_id, source, operation_id=None, create_result=None):
    require(os.geteuid() == 0, 'ROOT_REQUIRED')
    require(source in SOURCES, 'INVALID_STORAGE_SOURCE')
    if source == 'new':
        check_new_volume(volume_id, operation_id, create_result)
    else:
        require(operation_id is None and create_result is None, 'RECOVERY_VOLUME_CANNOT_BE_NEW')
    no_links(CONFIG)
    CONFIG.mkdir(mode=0o755, parents=True, exist_ok=True)
    owned_directory(CONFIG, 0, 0, 0o755)
    descriptor = os.open(CONFIG / 'prepare.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'r+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        desired = {'volumeId': volume_id, 'source': source, 'operationId': operation_id, 'ready': False}
        current = binding() if BINDING.exists() or BINDING.is_symlink() else None
        if current:
            require(dict(current, ready=False) == desired, 'STORAGE_BINDING_CONFLICT')
        if current and current['ready']:
            _, number = block_device(volume_id)
            if not inspect_mount(number):
                state = command('systemctl', 'show', 'mssql-server.service',
                                '--property=ActiveState', '--value').strip()
                require(state in ('inactive', 'failed'), 'SQL_SERVICE_MUST_BE_INACTIVE')
                mount_data(current)
            check(current)
            return

        state = command('systemctl', 'show', 'mssql-server.service', '--property=ActiveState', '--value').strip()
        require(state in ('inactive', 'failed'), 'SQL_SERVICE_MUST_BE_INACTIVE')
        install_units()
        device, number = block_device(volume_id)
        mounted = inspect_mount(number)
        if not mounted:
            signature = filesystem(device)
            if source == 'new':
                require(signature is None or current is not None, 'NEW_VOLUME_ALREADY_HAS_SIGNATURE')
            else:
                require(signature == 'xfs', 'RECOVERED_VOLUME_MUST_ALREADY_BE_XFS')
        else:
            require(current is not None, 'UNMANAGED_SQL_DATA_MOUNT')
            signature = 'xfs'

        if current is None:
            # Persist only after proving a new device had no signature.
            put(BINDING, json.dumps(desired).encode())
        if signature is None:
            require(source == 'new', 'FORMAT_ONLY_NEW_VOLUME')
            require(block_device(volume_id) == (device, number) and not inspect_mount(number)
                    and filesystem(device) is None, 'EBS_CHANGED_BEFORE_FORMAT')
            command('mkfs.xfs', str(device))  # Never force or erase a signature.
        mount_data(desired)
        if source == 'new' and not DATA.exists() and not DATA.is_symlink():
            user = pwd.getpwnam('mssql')
            DATA.mkdir(mode=0o700)
            os.chown(DATA, user.pw_uid, user.pw_gid)
        check(desired, require_ready=False)
        put(BINDING, json.dumps(dict(desired, ready=True)).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operations = parser.add_subparsers(dest='action', required=True)
    setup = operations.add_parser('prepare')
    setup.add_argument('--volume-id', required=True)
    setup.add_argument('--source', choices=SOURCES, required=True)
    setup.add_argument('--operation-id')
    setup.add_argument('--create-result', help='Small JSON receipt from the coordinator for a newly created blank volume')
    operations.add_parser('mount')
    verify = operations.add_parser('verify')
    verify.add_argument('--staging', action='append', default=[])
    verify.add_argument('--read-only-data', action='store_true')
    args = parser.parse_args()
    if args.action == 'prepare':
        require(args.create_result is None or len(args.create_result) <= 1024, 'BLANK_VOLUME_CREATE_RESULT_REQUIRED')
        result = json.loads(args.create_result) if args.create_result is not None else None
        prepare(args.volume_id, args.source, args.operation_id, result)
        value = binding()
    else:
        value = binding()
        if args.action == 'mount':
            require(os.geteuid() == 0 and value['ready'], 'SQL_STORAGE_NOT_READY')
            mount_data(value)
        check(value, writable=not getattr(args, 'read_only_data', False))
        for staging in getattr(args, 'staging', []):
            path = Path(staging)
            require(Path('/var/opt/mssql/backup') in path.parents and '..' not in path.parts,
                    'SQL_STAGING_PATH_SCOPE')
            no_links(path)
            existing = next(parent for parent in (path, *path.parents) if parent.exists())
            require(existing.stat().st_dev == Path('/').stat().st_dev, 'SQL_STAGING_MUST_BE_ON_ROOT')
            # systemd ReadWritePaths may bind the same EC2 root into its backup
            # namespace. Reject mounts backed by a different device.
            records = mount_records()
            root_devices = {device for target, device, *_ in records if target == Path('/')}
            require(len(root_devices) == 1 and not any(
                (target == path or path in target.parents) and device not in root_devices
                for target, device, *_ in records),
                    'SQL_STAGING_MOUNT_DENIED')
    print(json.dumps({'status': 'VOLUME_MOUNTED', 'volumeId': value['volumeId'], 'mountPath': str(MOUNT)}))


if __name__ == '__main__':
    try:
        main()
    except (StorageError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        code = str(error) if isinstance(error, StorageError) else 'SQL_STORAGE_FAILED'
        print(json.dumps({'status': 'FAILED', 'code': code}))
        raise SystemExit(1) from None
