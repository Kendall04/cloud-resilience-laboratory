"""Package the reviewed Linux Lambda dependencies and exact issuer source."""

import argparse
import base64
import hashlib
from pathlib import Path
import zipfile


def build(dependencies, output):
    own = Path(__file__).resolve().parent
    modules = {name: own / name for name in ('issuer.py', 'sql_tls.py')}
    for path in dependencies.rglob('*'):
        relative = path.relative_to(dependencies)
        if path.is_symlink():
            raise ValueError('Lambda dependency symlinks are unsupported')
        if path.is_file() and '__pycache__' not in relative.parts and relative.parts[0] != 'bin':
            name = relative.as_posix()
            if name in modules:
                raise ValueError('Duplicate issuer module')
            modules[name] = path
    if not all(any(name.startswith(package + '/') for name in modules) for package in ('cryptography', 'asn1crypto')):
        raise ValueError('Issuer dependencies missing')
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, path in sorted(modules.items()):
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes().replace(b'\r\n', b'\n') if path.parent == own else path.read_bytes(),
                             compress_type=zipfile.ZIP_DEFLATED)
    return base64.b64encode(hashlib.sha256(output.read_bytes()).digest()).decode()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dependencies', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    print(build(args.dependencies, args.output))
