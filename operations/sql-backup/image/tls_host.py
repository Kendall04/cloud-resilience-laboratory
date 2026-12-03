"""Host-local CSR, atomic TLS installation and recoverable renewal."""

import base64
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

import sql_storage as storage

HOST = 'sql.demo.internal'
TLS_ROOT = Path('/etc/terragrunt-demo/sql-tls')
FIELDS = {'accountId', 'region', 'instanceId', 'imageId', 'volumeId', 'provisioningId',
          'operationId', 'generation', 'caDerSha256', 'deadlineEpoch', 'mode', 'renewBeforeDays'}
PAIR = re.compile(r'pairs/[a-f0-9]{64}')


def encode(body):
    return base64.b64encode(body).decode()


def sha(body):
    return hashlib.sha256(body).hexdigest()


def serialized(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def admit(scope, identity, host_binding):
    storage.require(set(scope) == FIELDS and all(scope[key] == identity[key] for key in
        ('instanceId', 'imageId', 'accountId', 'region')), 'TLS_HOST_IDENTITY_MISMATCH')
    storage.require((scope['provisioningId'], scope['volumeId'], scope['caDerSha256']) ==
                    (host_binding['attemptId'], host_binding['volumeId'], host_binding['caDerSha256']) and
        scope['mode'] in ('INITIALIZE', 'RECOVER', 'MAINTENANCE') and
        type(scope['generation']) is int and scope['generation'] > 0 and
        isinstance(scope['operationId'], str) and 0 < len(scope['operationId']) <= 200 and
        type(scope['renewBeforeDays']) is int and 1 <= scope['renewBeforeDays'] <= 90 and
        type(scope['deadlineEpoch']) is int and 0 < scope['deadlineEpoch'] - time.time() <= 1800,
        'TLS_HOST_AUTHORIZATION_MISMATCH')
    stored = storage.binding()
    storage.require(stored['volumeId'] == scope['volumeId'] and stored['ready'], 'TLS_STORAGE_BINDING_MISMATCH')
    storage.check(stored)


def current(root):
    storage.no_links(root)
    link = root / 'current'
    if not link.exists() and not link.is_symlink():
        return None
    storage.require(link.is_symlink() and link.lstat().st_uid == 0, 'TLS_ACTIVE_POINTER_INVALID')
    target = os.readlink(link)
    storage.require(PAIR.fullmatch(target), 'TLS_ACTIVE_POINTER_INVALID')
    result = root / target
    storage.no_links(result)
    storage.owned_directory(result, 0, 0, 0o755)
    return result


def switch(root, pair):
    relative = pair.relative_to(root).as_posix()
    storage.require(PAIR.fullmatch(relative), 'TLS_PAIR_PATH_INVALID')
    directory = Path(tempfile.mkdtemp(dir=root, prefix='.activate-'))
    try:
        (directory / 'next').symlink_to(relative)
        os.replace(directory / 'next', root / 'current')
        descriptor = os.open(root, os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        (directory / 'next').unlink(missing_ok=True)
        directory.rmdir()


def directory(path, mode, uid=0, gid=0):
    storage.no_links(path)
    if not path.exists():
        path.mkdir(mode=mode)
    info = path.stat()
    storage.require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == mode and
                    (info.st_uid, info.st_gid) in ((0, 0), (uid, gid)), 'TLS_DIRECTORY_PERMISSIONS')
    # Reconcile a first creation interrupted before assigning mssql ownership.
    os.chown(path, uid, gid)


def public_file(path, limit=8192):
    storage.no_links(path)
    info = path.stat()
    storage.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                    not info.st_mode & 0o022 and 0 < info.st_size <= limit, 'TLS_PUBLIC_FILE_PERMISSIONS')
    return path.read_bytes()


def pair_for(root, scope):
    return root / 'pairs' / sha(serialized({'instance': scope['instanceId'],
        'provisioning': scope['provisioningId'], 'operation': scope['operationId'], 'generation': scope['generation']}))


def prepare(host, root, scope):
    pair = pair_for(root, scope)
    directory(root, 0o755)
    directory(pair.parent, 0o755)
    directory(pair, 0o755)
    intent = pair / 'binding.json'
    if intent.exists() or intent.is_symlink():
        storage.require(public_file(intent) == serialized(scope), 'TLS_HOST_OPERATION_CONFLICT')
    else:
        previous = current(root)
        if scope['mode'] == 'MAINTENANCE':
            storage.require(previous is not None, 'TLS_RENEWAL_REQUIRES_PREVIOUS_PAIR')
            host.verify_tls(scope['caDerSha256'], pair=previous)
            expiry = host.run('openssl', 'x509', '-in', str(previous / 'server.crt'), '-noout', '-checkend',
                              str(scope['renewBeforeDays'] * 86400))
            if expiry.returncode == 0:
                return {'status': 'TLS_RENEWAL_NOT_DUE', 'bindingSha256': sha(serialized(scope))}
            storage.require(expiry.returncode == 1, 'TLS_EXPIRY_CHECK_UNCONFIRMED')
        else:
            storage.require(previous is None, 'TLS_INITIAL_PAIR_ALREADY_EXISTS')
        storage.put(intent, serialized(scope), mode=0o600)
    user = host.sql_user
    key = pair / 'private/server.key'
    directory(key.parent, 0o700, user.pw_uid, user.pw_gid)
    storage.no_links(key)
    if not key.exists():
        data = host.checked('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
                            code='TLS_SERVER_KEY_GENERATION_FAILED')
        storage.put(key, data, mode=0o600)
    info = key.stat()
    storage.require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                    (info.st_uid, info.st_gid) in ((0, 0), (user.pw_uid, user.pw_gid)), 'TLS_SERVER_KEY_PERMISSIONS')
    os.chown(key, user.pw_uid, user.pw_gid)
    csr = host.checked('openssl', 'req', '-new', '-sha256', '-config', '/dev/null', '-subj', '/CN=' + HOST,
                       '-key', str(key), '-outform', 'DER', code='TLS_SERVER_CSR_GENERATION_FAILED')
    path = pair / 'server.csr'
    if path.exists() or path.is_symlink():
        storage.require(public_file(path) == csr, 'TLS_SERVER_CSR_CHANGED')
    else:
        storage.put(path, csr)
    return {'status': 'CSR_PREPARED', 'bindingSha256': sha(serialized(scope)), 'csrDer': encode(csr),
            'csrSha256': sha(csr)}


@contextlib.contextmanager
def inhibited_backup():
    control = Path('/var/opt/mssql/backup/v2/.service')
    marker = control / 'inhibited.json'
    lock_path = control / 'job.lock'
    storage.no_links(marker)
    storage.no_links(lock_path)
    storage.require(marker.is_file(), 'TLS_RENEWAL_REQUIRES_BACKUP_INHIBITED')
    with os.fdopen(os.open(lock_path, os.O_NOFOLLOW | os.O_RDWR), 'r+b') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def wait_for_pair(host, pair, seconds):
    original_deadline = host.deadline
    host.deadline = min(original_deadline, time.time() + seconds)
    try:
        while time.time() < host.deadline:
            try:
                if host.tls_live(pair):
                    return True
            except (OSError, subprocess.SubprocessError, storage.StorageError, RuntimeError):
                pass
            time.sleep(min(1, max(0, host.deadline - time.time())))
        return False
    finally:
        host.deadline = original_deadline


def rollback_result(host, prior, result):
    active_der = host.checked('openssl', 'x509', '-in', prior / 'server.crt', '-outform', 'DER',
                              code='TLS_ROLLBACK_CERTIFICATE_INVALID')
    return dict(result, status='TLS_ROLLED_BACK', activeCertificateSha256=sha(active_der))


def install(host, root, scope, artifact):
    pair = pair_for(root, scope)
    binding_sha = sha(serialized(scope))
    storage.require(public_file(pair / 'binding.json') == serialized(scope) and
                    set(artifact) == {'bindingSha256', 'csrSha256', 'rootDer', 'certificateDer'} and
                    artifact['bindingSha256'] == binding_sha and
                    artifact['csrSha256'] == sha(public_file(pair / 'server.csr')), 'TLS_INSTALL_SCOPE_MISMATCH')
    root_der, leaf_der = (base64.b64decode(artifact[key], validate=True) for key in ('rootDer', 'certificateDer'))
    storage.require(sha(root_der) == scope['caDerSha256'] and 0 < len(leaf_der) <= 4096 and
                    len(root_der) <= 4096, 'TLS_INSTALL_CERTIFICATE_INVALID')
    for path, body in ((pair / 'ca.crt', root_der), (pair / 'server.crt', leaf_der)):
        pem = host.checked('openssl', 'x509', '-inform', 'DER', '-outform', 'PEM', input=body,
                           code='TLS_INSTALL_CERTIFICATE_INVALID')
        if path.exists() or path.is_symlink():
            storage.require(public_file(path) == pem, 'TLS_INSTALL_CERTIFICATE_CHANGED')
        else:
            storage.put(path, pem)
    host.verify_tls(scope['caDerSha256'], pair=pair)
    journal = pair / 'activation.json'
    active = current(root)
    maintenance = scope['mode'] == 'MAINTENANCE'
    if journal.exists() or journal.is_symlink():
        state = json.loads(public_file(journal))
        storage.require(state['leafSha256'] == sha(leaf_der), 'TLS_INSTALL_JOURNAL_MISMATCH')
    else:
        storage.require((active is not None and active != pair) if maintenance else active is None,
                        'TLS_INSTALL_ACTIVE_PAIR_CONFLICT')
        state = {'prior': active.relative_to(root).as_posix() if active else None,
                 'leafSha256': sha(leaf_der), 'status': 'pending'}
        storage.put(journal, serialized(state), mode=0o600)
    prior_ref = state['prior']
    storage.require((isinstance(prior_ref, str) and PAIR.fullmatch(prior_ref)) if maintenance else prior_ref is None,
                    'TLS_INSTALL_PRIOR_PAIR_INVALID')
    prior = root / prior_ref if prior_ref else None
    storage.require(active in (prior, pair), 'TLS_INSTALL_POINTER_CHANGED')
    result = {'bindingSha256': binding_sha, 'certificateSha256': sha(leaf_der)}
    if not maintenance:
        if active != pair:
            switch(root, pair)
        storage.put(journal, serialized(dict(state, status='installed')), mode=0o600)
        return dict(result, status='TLS_INSTALLED')
    with inhibited_backup():
        if state['status'] == 'installed':
            storage.require(active == pair and host.tls_live(pair), 'TLS_RENEWAL_READBACK_FAILED')
            return dict(result, status='TLS_RENEWED')
        # Check the previous pair before switching or resuming a rollback.
        host.verify_tls(scope['caDerSha256'], pair=prior)
        if state['status'] in ('rollback', 'rolled-back'):
            if active != prior:
                switch(root, prior)
            if not wait_for_pair(host, prior, min(8, host.remaining())):
                host.restart_sql()
                storage.require(wait_for_pair(host, prior, min(35, host.remaining())), 'TLS_ROLLBACK_UNCONFIRMED')
            storage.put(journal, serialized(dict(state, status='rolled-back')), mode=0o600)
            return rollback_result(host, prior, result)
        storage.require(state['status'] == 'pending' and host.remaining() > 50, 'TLS_RENEWAL_WINDOW_TOO_SHORT')
        ready = active == pair and wait_for_pair(host, pair, min(8, host.remaining() - 40))
        if active != pair:
            switch(root, pair)
        try:
            if not ready:
                host.restart_sql()
                ready = wait_for_pair(host, pair, min(30, host.remaining() - 35))
        except (OSError, subprocess.SubprocessError, storage.StorageError, RuntimeError):
            ready = False
        if ready:
            storage.put(journal, serialized(dict(state, status='installed')), mode=0o600)
            return dict(result, status='TLS_RENEWED')
        # When the previous pair expires during the attempt, fail closed and retain the journal.
        storage.put(journal, serialized(dict(state, status='rollback')), mode=0o600)
        host.verify_tls(scope['caDerSha256'], pair=prior)
        switch(root, prior)
        host.restart_sql()
        storage.require(wait_for_pair(host, prior, min(35, host.remaining())), 'TLS_ROLLBACK_UNCONFIRMED')
        storage.put(journal, serialized(dict(state, status='rolled-back')), mode=0o600)
        return rollback_result(host, prior, result)
