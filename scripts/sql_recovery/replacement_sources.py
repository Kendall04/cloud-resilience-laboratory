"""Verify writer provenance and select a point using the Storage & TLS read ports."""

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import re

from .authority import RetentionWitness
from .service import digest


def utc(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")


def choose_source(points):
    """Prefer usable original data, then the freshest verified recovery point."""
    return max(points, key=lambda point: (
        point["kind"] == "ORIGINAL_VOLUME", point["recovery_at"], point["kind"] == "S3_BACKUP"
    ), default=None)


class SourceRejected(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise SourceRejected(reason)


class Sources:
    def __init__(self, cloud, adapter, snapshots, deployment, clock):
        self.cloud, self.adapter, self.snapshots, self.settings, self.clock = cloud, adapter, snapshots, deployment, clock

    def deployment(self, location):
        return self.adapter.Deployment(**self.settings["deployment"], **location)

    def locations(self):
        result = [self.deployment(location) for location in self.settings["locations"]]
        require(len(result) > 0 and len(result) == len({item.availability_zone_id for item in result}),
                "DESTINATION_BINDING_AMBIGUOUS")
        return result

    def source_host(self, binding, writer):
        instances = self.cloud.instances(binding, InstanceIds=[writer.instance_id])
        if not instances:
            return None
        require(len(instances) == 1, "SOURCE_IDENTITY_AMBIGUOUS")
        host = instances[0]
        tags = {tag["Key"]: tag["Value"] for tag in host.get("Tags", [])}
        # EC2 omits the VPC of an instance that is shutting down or terminated; its other identity fields remain.
        ending = host.get("State", {}).get("Name") in {"shutting-down", "terminated"}
        vpc_gone = host.get("VpcId") is None and ending
        require(host.get("InstanceId") == writer.instance_id and (host.get("VpcId") == binding.vpc_id or vpc_gone) and
                host.get("Placement", {}).get("AvailabilityZone") == writer.availability_zone and
                tags.get("SqlProvisioningId") == writer.provisioning_id, "SOURCE_IDENTITY_CHANGED")
        roots = [value["Ebs"]["VolumeId"] for value in host.get("BlockDeviceMappings", [])
                 if value["DeviceName"] == host.get("RootDeviceName")]
        require(roots == [writer.root_volume_id] or (not roots and ending),
                "SOURCE_ROOT_IDENTITY_CHANGED")
        return host

    def retention(self, state):
        binding = self.locations()[0]
        self.cloud.scope(binding)
        host = self.source_host(binding, state.writer)
        require(host and host["State"]["Name"] in {"running", "stopped"}, "SOURCE_RETENTION_NOT_OBSERVABLE")
        writer = state.writer
        data = [value["Ebs"] for value in host["BlockDeviceMappings"]
                if value.get("Ebs", {}).get("VolumeId") == writer.data_volume_id]
        disk = self.cloud.disk(writer.data_volume_id)
        require(len(data) == 1 and data[0]["DeleteOnTermination"] is False and disk,
                "SOURCE_RETENTION_UNVERIFIED")
        attachments = disk.get("Attachments", [])
        require(len(attachments) == 1 and attachments[0]["InstanceId"] == writer.instance_id and
                attachments[0]["DeleteOnTermination"] is False and attachments[0]["State"] == "attached",
                "SOURCE_ATTACHMENT_NOT_EXCLUSIVE")
        self.verify_data_disk(disk, state, binding)
        zone = self.cloud.ec2.describe_availability_zones(ZoneNames=[writer.availability_zone])["AvailabilityZones"]
        require(len(zone) == 1 and zone[0]["ZoneName"] == writer.availability_zone and
                re.fullmatch(r"[a-z0-9-]+-az[0-9]+", zone[0]["ZoneId"]), "SOURCE_ZONE_ID_UNCONFIRMED")
        require(disk.get("AvailabilityZoneId", zone[0]["ZoneId"]) == zone[0]["ZoneId"], "SOURCE_ZONE_ID_CHANGED")
        return RetentionWitness(binding.account_id, binding.region, binding.vpc_id, state.generation, writer,
                                zone[0]["ZoneId"], utc(disk["CreateTime"].timestamp()), disk.get("SnapshotId", ""),
                                disk["KmsKeyId"], int(self.clock()), host.get("PrivateIpAddress"))

    def verify_data_disk(self, disk, state, binding):
        tags = {tag["Key"]: tag["Value"] for tag in disk.get("Tags", [])}
        require(disk["VolumeId"] == state.writer.data_volume_id and disk["AvailabilityZone"] == state.writer.availability_zone
                and disk["VolumeType"] == "gp3" and disk["Encrypted"] is True and
                disk.get("MultiAttachEnabled", False) is False and disk["KmsKeyId"] == binding.data_key_arn and
                all(tags.get(key) == value for key, value in self.snapshots.SOURCE_TAGS.items()) and
                tags.get(self.snapshots.GENERATION_TAG) == str(state.generation), "SOURCE_DATA_IDENTITY_CHANGED")
        return tags

    def origin(self, state, binding):
        witness = state.retention
        require(witness and witness.writer == state.writer and witness.generation == state.generation and
                (witness.account, witness.region, witness.vpc, witness.data_key_arn) ==
                (binding.account_id, binding.region, binding.vpc_id, binding.data_key_arn),
                "AUTHENTICATED_SOURCE_RETENTION_REQUIRED")
        writer = state.writer
        return self.adapter.WriterOrigin(
            "sql-source-" + digest(asdict(witness)), writer.instance_id, writer.root_volume_id, writer.data_volume_id,
            state.generation, writer.availability_zone, witness.zone_id, witness.data_created_at,
            witness.data_snapshot_id, writer.provisioning_id
        )

    def termination(self, state, binding, *, reject_nonterminal=False):
        """Positive AWS termination and witnessed retention. Missing EC2 visibility never fences."""
        self.origin(state, binding)
        self.cloud.scope(binding)
        host = self.source_host(binding, state.writer)
        if reject_nonterminal and host:
            require(host["State"]["Name"] == "terminated", "SOURCE_REPLACEMENT_DIAGNOSIS_CHANGED")
        now = int(self.clock())
        if not host or host["State"]["Name"] != "terminated" or now <= state.retention.observed_at:
            return None
        return now

    def eligible_locations(self):
        locations = self.locations()
        self.cloud.scope(locations[0])
        zones = self.cloud.ec2.describe_availability_zones(ZoneIds=[value.availability_zone_id for value in locations])
        available = {(row["ZoneId"], row["ZoneName"]) for row in zones["AvailabilityZones"] if row["State"] == "available"}
        return [value for value in locations if (value.availability_zone_id, value.availability_zone) in available]

    def original_selector(self, state, binding, origin):
        disk = self.cloud.disk(origin.data_volume_id)
        require(disk and disk["State"] == "available" and disk["Attachments"] == [], "ORIGINAL_VOLUME_NOT_EXCLUSIVE")
        tags = self.verify_data_disk(disk, state, binding)
        require(utc(disk["CreateTime"].timestamp()) == origin.created_at and
                disk.get("SnapshotId", "") == origin.snapshot_id, "SOURCE_DISK_PROVENANCE_CHANGED")
        value = tags.get(self.snapshots.TARGET_TAG)
        require(value is None or value == self.snapshots.TARGET_VALUE, "ORIGINAL_DLM_SELECTOR_CHANGED")
        return value

    def plan(self, state, allow_original):
        locations = self.eligible_locations()
        if not locations:
            return None
        origin = self.origin(state, locations[0])
        same = next((value for value in locations if value.availability_zone_id == origin.availability_zone_id), None)
        terminal_at = None
        if allow_original:
            terminal_at = self.termination(state, same or locations[0], reject_nonterminal=True)
        if terminal_at and same:
            try:
                self.original_selector(state, same, origin)
                self.cloud.launch_contract(same)
                return {"kind": "ORIGINAL_VOLUME", "deployment": asdict(same), "origin": asdict(origin),
                        "snapshot": None, "backup": None, "terminal_at": terminal_at}
            except (SourceRejected, self.adapter.Rejected):
                # An invalid original is not a usable point. The separate snapshot verifier may qualify a copy.
                pass
        choices = []
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        for binding in locations:
            if binding.availability_zone_id == origin.availability_zone_id:
                continue
            policy = self.snapshots.Policy(binding.account_id, binding.region, binding.snapshot_policy_id)
            writer = self.snapshots.WriterVolume(origin.data_volume_id, state.generation, binding.data_key_arn,
                                                 datetime.fromtimestamp(state.activated_at, timezone.utc))
            points, _ = self.snapshots.discover_recovery_snapshots(
                self.cloud.ec2, policy, writer, now=now, max_age=timedelta(seconds=binding.snapshot_max_age_seconds))
            if points:
                self.cloud.launch_contract(binding)
                best = points[0]
                point = self.adapter.SnapshotSelection(
                    "sql-point-" + best.snapshot_id, best.snapshot_id, utc(best.started_at.timestamp()),
                    best.volume_size_gib, utc(state.activated_at))
                choices.append({"kind": "EBS_SNAPSHOT", "deployment": asdict(binding), "origin": asdict(origin),
                                "snapshot": asdict(point), "backup": None, "recovery_at": best.started_at.timestamp()})
        if self.settings.get("s3_enabled") is True:
            ordered = sorted(locations, key=lambda location: not allow_original and
                             location.availability_zone_id == origin.availability_zone_id)
            binding = ordered[0]
            backup = self.backup_point(state, binding, origin, now)
            if backup:
                self.cloud.launch_contract(binding)
                choices.append({"kind": "S3_BACKUP", "deployment": asdict(binding), "origin": asdict(origin),
                                "snapshot": None, "backup": asdict(backup),
                                "recovery_at": self.adapter.epoch(backup.started_at)})
        chosen = choose_source(choices)
        if chosen and "terminal_at" not in chosen:
            # The promotion fence is re-derived at later steps; pin the termination observed now so a later
            # reading never changes its digest. Without a positive termination there is no fence to pin.
            observed = terminal_at if terminal_at is not None else self.termination(state, locations[0])
            if observed is not None:
                chosen["terminal_at"] = observed
        return chosen

    def backup_point(self, state, binding, origin, now):
        from sql_backups import WriterLineage, discover_recovery_backups

        reader = self.adapter.Admission("recovery-source-inspection", int(self.clock()) + 60, binding, origin,
                                        public_backup_config=self.settings["public_backup_config"])
        activated = datetime.fromtimestamp(state.activated_at, timezone.utc)
        writer = WriterLineage(origin.generation, origin.instance_id, origin.provisioning_id,
                               origin.data_volume_id, activated)
        points, rejected = discover_recovery_backups(self.cloud.s3, reader.backup_store(), writer, now=now,
                                                    max_age=timedelta(seconds=binding.backup_max_age_seconds))
        if {"BACKUP_READ_DENIED", "BACKUP_KMS_UNAVAILABLE"} & set(rejected.values()):
            raise self.adapter.Unavailable("BACKUP_INVENTORY_UNCONFIRMED")
        if not points:
            return None
        point = points[0]
        ref = "sql-point-" + self.adapter.digest([point.manifest_key, point.manifest_version, point.backup_version])
        return self.adapter.BackupSelection(
            ref, point.manifest_key, point.manifest_version, point.backup_version, point.sha256, point.bytes,
            utc(point.started_at.timestamp()), origin.generation, origin.instance_id, origin.provisioning_id,
            origin.data_volume_id, utc(activated.timestamp()), max_age_seconds=binding.backup_max_age_seconds)
