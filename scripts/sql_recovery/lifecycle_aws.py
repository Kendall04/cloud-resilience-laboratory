"""Observe and retire the exact DEV SQL resources authorized in the registry."""

from types import SimpleNamespace

from .authority import WriterIdentity
from .promotion_aws import address, tags
from .replacement_sources import require


SQL_HOST_TAGS = {"Project": "demo", "Environment": "dev", "Role": "sql"}


class AwsLifecycle:
    def __init__(self, promotion):
        self.promotion = promotion
        self.sources = promotion.sources
        self.cloud, self.ec2 = self.sources.cloud, promotion.ec2
        self.binding = self.sources.locations()[0]
        self.snapshots = self.sources.snapshots

    def inventory(self):
        self.cloud.scope(self.binding)
        cluster = self.promotion.settings["cluster"]
        expected = set(self.promotion.settings["services"])
        require(len(expected) == 2, "LIFECYCLE_ECS_SCOPE_UNVERIFIED")
        answer = self.promotion.ecs.describe_services(cluster=cluster, services=sorted(expected))
        services = answer["services"]
        require(not answer.get("failures") and {row["serviceArn"] for row in services} == expected and
                all(row["clusterArn"] == cluster and row["status"] == "ACTIVE" and
                    row["runningCount"] == row["pendingCount"] == row["desiredCount"] == 0 for row in services),
                "LIFECYCLE_ECS_NOT_DRAINED")
        for service in services:
            running = self.promotion.ecs.list_tasks(cluster=cluster, serviceName=service["serviceName"],
                                                     desiredStatus="RUNNING")
            require(not running["taskArns"] and not running.get("nextToken"), "LIFECYCLE_ECS_NOT_DRAINED")
            stopping = self.promotion.ecs.list_tasks(cluster=cluster, serviceName=service["serviceName"],
                                                      desiredStatus="STOPPED")
            ids = stopping["taskArns"]
            require(not stopping.get("nextToken"), "LIFECYCLE_ECS_TASK_INVENTORY_INCOMPLETE")
            if ids:
                tasks = self.promotion.ecs.describe_tasks(cluster=cluster, tasks=ids)
                require(not tasks.get("failures") and {task["taskArn"] for task in tasks["tasks"]} == set(ids) and
                        all(task["clusterArn"] == cluster and task["lastStatus"] == "STOPPED"
                            for task in tasks["tasks"]), "LIFECYCLE_ECS_NOT_DRAINED")
        hosts = self.cloud.instances(self.binding, Filters=[
            {"Name": "vpc-id", "Values": [self.binding.vpc_id]},
            *[{"Name": "tag:" + key, "Values": [value]} for key, value in SQL_HOST_TAGS.items()],
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
        ])
        disks = self.ec2.describe_volumes(Filters=[
            {"Name": "tag:Project", "Values": ["demo"]},
            {"Name": "tag:Environment", "Values": ["dev"]},
            {"Name": "tag:Role", "Values": ["sql-data", "root-ebs"]},
        ])
        require(not disks.get("NextToken"), "LIFECYCLE_VOLUME_INVENTORY_INCOMPLETE")
        data, roots = [], []
        for disk in disks["Volumes"]:
            role = tags(disk).get("Role")
            require(role in {"sql-data", "root-ebs"}, "LIFECYCLE_VOLUME_INVENTORY_INCOMPLETE")
            (data if role == "sql-data" else roots).append(disk)
        record = self.promotion.record(self.binding, allow_absent=True)
        return hosts, data, roots, record

    def verify_empty(self):
        hosts, disks, roots, record = self.inventory()
        require(not hosts and not disks and not roots and record is None and not self.policy_snapshots(),
                "LIFECYCLE_SQL_RESOURCES_STILL_PRESENT")

    def policy_snapshots(self):
        """Every snapshot of the lab's DLM policy, pending and unmanaged lineages included."""
        # The lab always has its DLM policy; a binding without it would retire while leaving snapshots behind.
        require(self.binding.snapshot_policy_id, "LIFECYCLE_SNAPSHOT_POLICY_UNBOUND")
        policy = self.snapshots.Policy(self.binding.account_id, self.binding.region, self.binding.snapshot_policy_id)
        return sorted(self.snapshots.list_policy_snapshots(self.ec2, policy), key=lambda row: row["SnapshotId"])

    def late_snapshots(self, plan):
        """Snapshots that DLM finished after the plan was recorded; a full retirement removes them too."""
        planned = {effect["snapshot"] for effect in plan if effect["action"] == "deleteSnapshot"}
        return [{"action": "deleteSnapshot", "snapshot": row["SnapshotId"]}
                for row in self.policy_snapshots() if row["SnapshotId"] not in planned]

    def host(self, identity, *, allow_gone=False):
        # A first-writer attempt that failed before creating its data volume has only a host and a root.
        writer = (WriterIdentity(**identity) if identity["data_volume_id"] else
                  SimpleNamespace(**identity))
        host = self.sources.source_host(self.binding, writer)
        if host is None and allow_gone:
            # EC2 stops listing a terminated instance after about an hour. A retirement may still remove what it
            # left, but only when its root volume, deleted with it, is gone too: such a host cannot be running.
            require(self.cloud.disk(identity["root_volume_id"]) is None, "LIFECYCLE_HOST_IDENTITY_UNVERIFIED")
            return None
        require(host and all(tags(host).get(key) == value for key, value in SQL_HOST_TAGS.items()),
                "LIFECYCLE_HOST_IDENTITY_UNVERIFIED")
        return host

    def disk(self, volume_id):
        disk = self.cloud.disk(volume_id)
        if disk is not None:
            require(disk["VolumeId"] == volume_id and disk["State"] in {"available", "in-use", "deleting", "deleted"} and
                    disk["AvailabilityZone"] in {location.availability_zone for location in self.sources.locations()} and
                    disk["Encrypted"] is True and disk["VolumeType"] == "gp3" and
                    disk["KmsKeyId"] == self.binding.data_key_arn and not disk.get("MultiAttachEnabled") and
                    all(tags(disk).get(key) == value for key, value in self.snapshots.SOURCE_TAGS.items()),
                    "LIFECYCLE_DATA_IDENTITY_UNVERIFIED")
        return disk

    def plan(self, identities, volumes, writer):
        hosts, discovered, roots, record = self.inventory()
        require({host["InstanceId"] for host in hosts} <= {item["instance_id"] for item in identities},
                "UNREGISTERED_SQL_HOST_PRESENT")
        require({disk["VolumeId"] for disk in roots} <= {item["root_volume_id"] for item in identities},
                "UNREGISTERED_SQL_ROOT_PRESENT")
        require({disk["VolumeId"] for disk in discovered} == set(volumes) and
                {item["data_volume_id"] for item in identities if item["data_volume_id"]} <= set(volumes),
                "EXACT_DATA_DELETION_APPROVAL_REQUIRED")
        plan = []
        expected_ip = None
        for index, identity in enumerate(identities):
            host = self.host(identity, allow_gone=True)
            state = host["State"]["Name"] if host else "terminated"
            require(state in {"stopped", "terminated"}, "LIFECYCLE_HOST_MUST_BE_STOPPED")
            if index == 0:
                expected_ip = ((host or {}).get("PrivateIpAddress") or
                               (writer.retention.private_ipv4 if writer and writer.retention else None))
            if state == "stopped":
                # Runtime was drained and stopped by the operator. Termination must never delete data.
                self.stopped(host, identity)
            plan.append({"action": "terminate", "identity": identity, "confirmedTerminated": state == "terminated"})
            plan.append({"action": "waitForRootRelease", "volume": identity["root_volume_id"]})
        if record is not None:
            require(expected_ip and record["ResourceRecords"] == [{"Value": address(expected_ip)}],
                    "RETIREMENT_DNS_IDENTITY_UNVERIFIED")
            plan.insert(0, {"action": "removeDns", "record": record})
        for volume_id in volumes:
            disk = self.disk(volume_id)
            require(disk and disk["State"] in {"available", "in-use"} and
                    all(item["InstanceId"] in {host["instance_id"] for host in identities}
                        for item in disk["Attachments"]), "LIFECYCLE_DATA_ATTACHMENT_UNVERIFIED")
            plan.extend([{"action": "removeSelector", "volume": volume_id}, {"action": "deleteVolume", "volume": volume_id}])
        # Snapshots go last: DLM no longer manages a lineage whose selector was removed, so a full retirement
        # deletes every snapshot of the lab's policy instead of leaving billable points behind.
        plan.extend({"action": "deleteSnapshot", "snapshot": row["SnapshotId"]} for row in self.policy_snapshots())
        return plan

    # Candidate discard ------------------------------------------------------------------------------------------

    def candidate_host(self, identity):
        """The exact candidate host, or None once EC2 no longer lists it after termination."""
        self.cloud.scope(self.binding)
        host = self.sources.source_host(self.binding, SimpleNamespace(**identity))
        require(host is None or all(tags(host).get(key) == value for key, value in SQL_HOST_TAGS.items()),
                "LIFECYCLE_HOST_IDENTITY_UNVERIFIED")
        return host

    def discardable(self, host, identity, keep):
        """Termination removes only the candidate: its root goes with it and every data disk survives it."""
        mappings = {entry["Ebs"]["VolumeId"]: entry["Ebs"] for entry in host["BlockDeviceMappings"]}
        root, data = identity["root_volume_id"], identity["data_volume_id"]
        require(root in mappings and mappings[root]["DeleteOnTermination"] is True and
                set(mappings) <= {root, data, keep} - {None} and
                all(value["DeleteOnTermination"] is False for name, value in mappings.items() if name != root),
                "LIFECYCLE_DISK_RETENTION_UNVERIFIED")
        protection = self.ec2.describe_instance_attribute(InstanceId=identity["instance_id"], Attribute="disableApiTermination")
        require(protection["InstanceId"] == identity["instance_id"] and
                protection["DisableApiTermination"]["Value"] is False, "LIFECYCLE_TERMINATION_PROTECTED")
        # The writer's own volume is only released from a host the operator stopped, so SQL shut down cleanly.
        require(keep not in mappings or host["State"]["Name"] == "stopped", "CANDIDATE_MUST_BE_STOPPED")
        for volume in set(mappings) - {root}:
            self.check_volume_modification(volume)

    def discard_plan(self, identity, keep):
        host = self.candidate_host(identity)
        state = host["State"]["Name"] if host else "terminated"
        if state not in {"shutting-down", "terminated"}:
            self.discardable(host, identity, keep)
        plan = [{"action": "terminate", "identity": identity, "confirmedTerminated": state == "terminated",
                 "keep": keep, "scope": "candidate"},
                {"action": "waitForRootRelease", "volume": identity["root_volume_id"]}]
        created = identity["data_volume_id"] if identity["data_volume_id"] not in {None, keep} else None
        disk = self.disk(created) if created else None
        if disk is not None:
            require(all(item["InstanceId"] == identity["instance_id"] for item in disk["Attachments"]),
                    "LIFECYCLE_DATA_ATTACHMENT_UNVERIFIED")
            plan.extend([{"action": "removeSelector", "volume": created, "scope": "candidate"},
                         {"action": "deleteVolume", "volume": created, "scope": "candidate"}])
        return plan

    def verify_discarded(self, identity, keep, writer):
        """The candidate is gone and the writer's volume is intact; report any other SQL resource left over."""
        host = self.candidate_host(identity)
        require(host is None or host["State"]["Name"] == "terminated", "CANDIDATE_STILL_PRESENT")
        require(self.cloud.disk(identity["root_volume_id"]) is None, "CANDIDATE_ROOT_STILL_PRESENT")
        created = identity["data_volume_id"] if identity["data_volume_id"] not in {None, keep} else None
        require(not created or self.disk(created) is None, "CANDIDATE_VOLUME_STILL_PRESENT")
        if keep:
            disk = self.disk(keep)
            require(disk and disk["State"] in {"available", "in-use"} and
                    all(item["InstanceId"] != identity["instance_id"] for item in disk["Attachments"]),
                    "WRITER_DATA_VOLUME_NOT_RETAINED")
        hosts = self.cloud.instances(self.binding, Filters=[
            {"Name": "vpc-id", "Values": [self.binding.vpc_id]},
            *[{"Name": "tag:" + key, "Values": [value]} for key, value in SQL_HOST_TAGS.items()],
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
        ])
        disks = self.ec2.describe_volumes(Filters=[
            {"Name": "tag:Project", "Values": ["demo"]}, {"Name": "tag:Environment", "Values": ["dev"]},
            {"Name": "tag:Role", "Values": ["sql-data", "root-ebs"]}])
        known = {writer.instance_id, writer.root_volume_id, writer.data_volume_id}
        found = {host["InstanceId"] for host in hosts} | {disk["VolumeId"] for disk in disks["Volumes"]}
        return sorted(found - known)

    def stopped(self, host, identity):
        mappings = {entry["Ebs"]["VolumeId"]: entry["Ebs"] for entry in host["BlockDeviceMappings"]}
        data = identity["data_volume_id"]
        require(set(mappings) == {identity["root_volume_id"]} | ({data} if data else set()) and
                mappings[identity["root_volume_id"]]["DeleteOnTermination"] is True and
                (not data or mappings[data]["DeleteOnTermination"] is False), "LIFECYCLE_DISK_RETENTION_UNVERIFIED")
        protection = self.ec2.describe_instance_attribute(InstanceId=identity["instance_id"], Attribute="disableApiTermination")
        require(protection["InstanceId"] == identity["instance_id"] and
                protection["DisableApiTermination"]["Value"] is False, "LIFECYCLE_TERMINATION_PROTECTED")
        if not data:
            return
        disk = self.disk(identity["data_volume_id"])
        require(disk and len(disk["Attachments"]) == 1 and
                disk["Attachments"][0]["InstanceId"] == identity["instance_id"] and
                disk["Attachments"][0]["DeleteOnTermination"] is False and
                disk["Attachments"][0]["State"] == "attached", "LIFECYCLE_DATA_ATTACHMENT_UNVERIFIED")
        self.check_volume_modification(identity["data_volume_id"])

    def check_volume_modification(self, volume_id):
        # By ID, EC2 answers InvalidVolumeModification.NotFound for a volume never modified; a filter lists none.
        modification = self.ec2.describe_volumes_modifications(Filters=[{"Name": "volume-id", "Values": [volume_id]}])
        require(not modification.get("NextToken") and all(row["VolumeId"] == volume_id and
                row["ModificationState"] in {"completed", "failed"} for row in modification.get("VolumesModifications", [])),
                "LIFECYCLE_VOLUME_MODIFICATION_ACTIVE")

    def observed(self, effect):
        action = effect["action"]
        if action == "removeDns":
            return self.promotion.record(self.binding, allow_absent=True) is None
        if action == "terminate" and effect.get("scope") == "candidate":
            host = self.candidate_host(effect["identity"])
            return effect["confirmedTerminated"] or host is None or host["State"]["Name"] == "terminated"
        if action == "terminate":
            if effect["confirmedTerminated"]:
                return True
            # A retirement resumed long after its terminate finds no host: gone with its root is terminated.
            host = self.host(effect["identity"], allow_gone=True)
            return host is None or host["State"]["Name"] == "terminated"
        if action == "waitForRootRelease":
            return self.cloud.disk(effect["volume"]) is None
        if action == "deleteSnapshot":
            return all(row["SnapshotId"] != effect["snapshot"] for row in self.policy_snapshots())
        disk = self.disk(effect["volume"])
        return disk is None or (action == "removeSelector" and self.snapshots.TARGET_TAG not in tags(disk))

    def preflight(self, effect):
        action = effect["action"]
        if action == "waitForRootRelease":
            return False
        if effect.get("scope") == "candidate":
            # A discard leaves the writer and ECS serving: only the candidate's own resources are checked.
            self.cloud.scope(self.binding)
            if action == "terminate":
                if effect["confirmedTerminated"]:
                    return False
                host = self.candidate_host(effect["identity"])
                if host is None or host["State"]["Name"] in {"shutting-down", "terminated"}:
                    return False
                if host["State"]["Name"] in {"pending", "stopping"}:
                    return False
                self.discardable(host, effect["identity"], effect["keep"])
                return True
        else:
            self.inventory()
        if action == "removeDns":
            require(self.promotion.record(self.binding, allow_absent=True) == effect["record"], "RETIREMENT_DNS_CHANGED")
            return True
        if action == "deleteSnapshot":
            row = next((row for row in self.policy_snapshots() if row["SnapshotId"] == effect["snapshot"]), None)
            if row is None or row["State"] == "pending":
                return False
            labels = tags(row)
            require(labels.get(self.snapshots.MARKER_TAG) == self.snapshots.MARKER_VALUE and
                    labels.get("Environment") == "dev", "LIFECYCLE_SNAPSHOT_IDENTITY_UNVERIFIED")
            return True
        if action == "terminate":
            if effect["confirmedTerminated"]:
                return False
            host = self.host(effect["identity"], allow_gone=True)
            if host is None or host["State"]["Name"] in {"shutting-down", "terminated"}:
                return False
            require(host["State"]["Name"] == "stopped", "LIFECYCLE_HOST_MUST_BE_STOPPED")
            self.stopped(host, effect["identity"])
            return True
        disk = self.disk(effect["volume"])
        if disk is None or disk["State"] == "deleting":
            return False
        require(disk["State"] == "available" and disk["Attachments"] == [], "LIFECYCLE_VOLUME_NOT_DETACHED")
        value = tags(disk).get(self.snapshots.TARGET_TAG)
        require(value == (self.snapshots.TARGET_VALUE if action == "removeSelector" else None),
                "LIFECYCLE_VOLUME_SELECTOR_CHANGED")
        self.check_volume_modification(effect["volume"])
        return True

    def dispatch(self, effect):
        action = effect["action"]
        if action == "removeDns":
            self.promotion.dns.change_resource_record_sets(HostedZoneId=self.promotion.settings["zone_id"],
                ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": effect["record"]}]})
        elif action == "terminate":
            self.ec2.terminate_instances(InstanceIds=[effect["identity"]["instance_id"]])
        elif action == "removeSelector":
            self.ec2.delete_tags(Resources=[effect["volume"]],
                                 Tags=[{"Key": self.snapshots.TARGET_TAG, "Value": self.snapshots.TARGET_VALUE}])
        elif action == "deleteVolume":
            self.ec2.delete_volume(VolumeId=effect["volume"])
        elif action == "deleteSnapshot":
            self.ec2.delete_snapshot(SnapshotId=effect["snapshot"])
        else:
            raise ValueError("Unrecognized retirement effect")
