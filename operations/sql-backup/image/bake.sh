#!/bin/bash
# Runs only on the temporary Packer builder.
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive ACCEPT_EULA=Y
cd /tmp/sql-image-inputs
[[ $INPUTS_SHA256 =~ ^[a-f0-9]{64}$ && $BASE_AMI =~ ^ami-[a-f0-9]{17}$ ]]
python3 -I -B lock_inputs.py verify . --base-ami "$BASE_AMI" --expected "$INPUTS_SHA256"
# Preserve the pinned SSM version across launches. Upgrade by publishing a new image.
snap refresh --hold=forever amazon-ssm-agent

# Stop package-triggered starts. SQL remains masked after sealing.
systemctl mask --now mssql-server.service apt-daily.timer apt-daily-upgrade.timer
systemctl stop apt-daily.service apt-daily-upgrade.service unattended-upgrades.service
test ! -e /usr/sbin/policy-rc.d
trap 'rm -f /usr/sbin/policy-rc.d' EXIT
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
# Offline install from the sealed closure only. APT sees no repository sources or lists, so
# it can neither download nor prefer the base image's archive copies of identical versions.
# Jammy's --no-download leaves local archives with relative names that dpkg rejects.
offline="$(mktemp -d)"
mkdir -p "$offline/lists/partial" "$offline/sources.list.d"
: > "$offline/sources.list"
apt-get --no-install-recommends -o "Dir::Etc::SourceList=$offline/sources.list" -o "Dir::Etc::SourceParts=$offline/sources.list.d" -o "Dir::State::Lists=$offline/lists" install -y "$PWD"/*.deb
rm -rf "$offline"
# The package postinst records its debconf default (SQL Agent disabled) in mssql.conf. The host
# writes the reviewed [network] configuration at first boot and rejects any other file.
conf=/var/opt/mssql/mssql.conf
if [[ -e $conf || -L $conf ]]; then
  [[ ! -L $conf && $(tr -d '[:space:]' < "$conf") == '[sqlagent]enabled=false' ]]
  rm "$conf"
fi
rm /usr/sbin/policy-rc.d
trap - EXIT

python3 -I -B - "$INPUTS_SHA256" <<'PY'
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()

versions = json.loads(Path('versions.json').read_text())
for name, expected in versions['packages'].items():
    installed = output('dpkg-query', '-W', '-f=${db:Status-Status} ${Version}', name)
    if installed != 'installed ' + expected:
        sys.exit('Installed package version mismatch: ' + name)
ssm = output('snap', 'list', 'amazon-ssm-agent').splitlines()[1].split()
if ssm[1] != versions['ssmAgent'] or output('systemctl', 'is-enabled',
        'snap.amazon-ssm-agent.amazon-ssm-agent.service') != 'enabled':
    sys.exit('Unexpected SSM agent')

spec = importlib.util.spec_from_file_location('sql_package', Path.cwd() / 'package.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)
sha = next(line.split()[0] for line in Path('SHA256SUMS').read_text().splitlines()
           if line.endswith('  sql-backup.tar'))
manifest, files = package.inspect(Path('sql-backup.tar'), sha)
if manifest['SourceCommit'] != versions['sqlBackupSourceCommit'] or not manifest.get('BinaryComponent'):
    sys.exit('Reviewed SQL package or source commit missing')
if files['sql_storage.py'] != Path('sql_storage.py').read_bytes().replace(b'\r\n', b'\n'):
    sys.exit('SQL package storage helper differs from the build source')
root = Path('/opt/terragrunt-demo/sql-backup')
root.mkdir(parents=True)
for name, body in files.items():
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    path.chmod(manifest['Files'][name]['Mode'])
bootstrap = root / 'bootstrap.py'
bootstrap.write_bytes(Path('bootstrap.py').read_bytes().replace(b'\r\n', b'\n'))
bootstrap.chmod(0o755)
tls_host = Path('tls_host.py').read_bytes().replace(b'\r\n', b'\n')
if package.digest(tls_host) != versions['tlsHostSha256']:
    sys.exit('TLS host source checksum mismatch')
root.joinpath('tls_host.py').write_bytes(tls_host)
receipt = dict(versions, inputsSha256=sys.argv[1], packageSha256=sha)
root.joinpath('image-receipt.json').write_text(json.dumps(receipt, sort_keys=True) + '\n')
if package.digest(bootstrap.read_bytes()) != versions['bootstrapSha256']:
    sys.exit('Bootstrap source checksum mismatch')
binary_info = json.loads(output(str(root / 'bin/SqlBackup'), 'build-info'))
if binary_info['SourceCommit'] != manifest['BinaryComponent']['SourceCommit']:
    sys.exit('SQL binary source commit mismatch')
for name in ('sql-backup.service', 'sql-backup.timer'):
    template = files[name + '.in'].decode()
    body = template.replace('@SERVICE_USER@', 'mssql').replace('@STAGING@', '/var/opt/mssql/backup/v2')
    Path('/etc/systemd/system', name).write_text(body)
PY
systemctl daemon-reload

systemctl stop snap.amazon-ssm-agent.amazon-ssm-agent.service
rm -rf /var/lib/amazon/ssm /var/log/amazon/ssm /root/.aws /home/ubuntu/.aws
[[ -z $(find /var/opt/mssql -type f \( -iname '*.mdf' -o -iname '*.ldf' -o -iname '*.ndf' -o -iname '*.key' -o -name mssql.conf \) -print -quit) ]]
[[ ! -e /etc/terragrunt-demo && ! -e /var/lib/terragrunt-demo ]]
[[ $(systemctl is-enabled mssql-server.service || true) == masked ]]

apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/sql-image-inputs
rm -f /etc/ssh/ssh_host_* /root/.bash_history /home/ubuntu/.bash_history
rm -f /home/ubuntu/.ssh/authorized_keys /root/.ssh/authorized_keys
cloud-init clean --logs --machine-id --seed
