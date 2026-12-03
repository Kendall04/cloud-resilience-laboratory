"""Build the recovery gateway ZIP locally without contacting AWS."""

import argparse
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


# Reviewed Storage & TLS adapter files from operations/sql-backup, LF-normalized SHA-256.
# The adapter imports every module listed here; a missing one fails only inside Lambda.
STORAGE_SOURCES = {
    "recovery/recovery_adapter.py": "f30600644d6dc2df30a80e4ed545579b1d92634ee9293b9126d54cab6550cb71",
    "recovery/recovery_aws.py": "f290aebb1c6c0b110934ffb6d88d244e380762ed523ee8f12c98736397f1b5d2",
    "recovery/tls_steps.py": "5f58f605f9da02cbc5805db9450b18f3dfa2330ffa90aa94f4dea257b621e8a8",
    "recovery/backup_steps.py": "315bc976a06c978b2f39e6b9fb2f59b9c5247f769bacf5bfe20377607488b5c3",
    "recovery/producer_steps.py": "a9d2651b7a1b0c2898b44868f94d8f6eef7a52be81b360134e2f792a2fdc52a6",
    "recovery/runtime_steps.py": "6cd117737511a996be96c72b1f2547c031327f42f5d99ee1c38357e31ef6bcb6",
    "storage/ebs_snapshots.py": "486e94a691b9e55c462aec33fb1bc9506fc16b4bfda2bb39f5cb462c5a0546f4",
    "storage/sql_backups.py": "774b8371516aaf01d8c8445b64f993c2c34d88ad0ba5f778cc784a32c575b6d6",
    "package.py": "a626c88dfcda4daaa5233065d0767c62cee1f7af3f25f0d63fd45f6e556b016f",
}


def package(path, *, storage_source=None, replacement_manifest=None):
    if (storage_source is None) != (replacement_manifest is None):
        raise ValueError("Supply both the reviewed Storage & TLS sources and the replacement manifest")
    source = Path(__file__).resolve().parent
    members = {f"sql_recovery/{name}": (source / name).read_bytes().replace(b"\r\n", b"\n")
               for name in ("__init__.py", "authority.py", "dynamodb.py", "instance.py", "service.py",
                            "service_gateway.py", "replacement.py", "replacement_gateway.py", "replacement_sources.py",
                            "promotion.py", "promotion_aws.py", "promotion_storage.py",
                            "initial.py", "lifecycle.py", "lifecycle_aws.py", "lifecycle_gateway.py", "maintenance.py",
                            "continuation.py", "backup_health.py", "monitor.py", "monitor_gateway.py")}
    if storage_source:
        for name, expected in STORAGE_SOURCES.items():
            data = (storage_source / name).read_bytes().replace(b"\r\n", b"\n")
            if sha256(data).hexdigest() != expected:
                raise ValueError(f"Storage & TLS source hash changed for {name}")
            members[Path(name).name] = data
        members["sql_recovery/replacement-manifest.json"] = replacement_manifest.read_bytes()
    with ZipFile(path, "x", compression=ZIP_DEFLATED) as archive:
        for name, data in sorted(members.items()):
            archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
    return b64encode(sha256(path.read_bytes()).digest()).decode("ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--storage-source", type=Path)
    parser.add_argument("--replacement-manifest", type=Path)
    args = parser.parse_args()
    print(package(args.output, storage_source=args.storage_source, replacement_manifest=args.replacement_manifest))
