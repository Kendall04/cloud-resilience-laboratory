"""Read and reconcile the coordinator's EC2, private DNS and ECS control-plane effects."""

from ipaddress import IPv4Address

from .replacement_sources import require


HOSTNAME = "sql.demo.internal."


def tags(resource):
    return {tag["Key"]: tag["Value"] for tag in resource.get("Tags", [])}


def address(value):
    try:
        ip = IPv4Address(value)
    except (ValueError, TypeError):
        require(False, "PRIVATE_ADDRESS_UNVERIFIED")
    require(any(ip.packed[0] == first and low <= ip.packed[1] <= high
                for first, low, high in ((10, 0, 255), (172, 16, 31), (192, 168, 168))),
            "PRIVATE_ADDRESS_UNVERIFIED")
    return str(ip)


class AwsPromotion:
    def __init__(self, sources, dns, ecs, settings, verify_application, *, activation=None, backups=None):
        self.sources, self.ec2 = sources, sources.cloud.ec2
        self.dns, self.ecs, self.settings = dns, ecs, settings
        self.verify_application = verify_application
        self.activation, self.backups = activation, backups

    def retirement(self, state, binding):
        """Retirement of an already stopped host is the only autonomous terminate policy."""
        self.sources.cloud.scope(binding)
        host = self.sources.source_host(binding, state.writer)
        if not host or host["State"]["Name"] != "stopped" or host.get("StateReason", {}).get("Code") != "Server.ScheduledStop":
            return None
        require(all(tags(host).get(key) == value for key, value in
                    {"Project": "demo", "Environment": "dev", "Role": "sql"}.items()),
                "SOURCE_RETIREMENT_SCOPE_CHANGED")
        witness = self.sources.retention(state)
        require(state.retention and (witness.data_created_at, witness.data_snapshot_id, witness.data_key_arn) ==
                (state.retention.data_created_at, state.retention.data_snapshot_id, state.retention.data_key_arn),
                "SOURCE_RETENTION_CHANGED")
        identity = state.writer.instance_id
        control = self.ec2.describe_instance_status(InstanceIds=[identity], IncludeAllInstances=True)
        statuses = control.get("InstanceStatuses", [])
        require(len(statuses) == 1 and not control.get("NextToken") and
                statuses[0]["InstanceId"] == identity and statuses[0]["InstanceState"]["Name"] == "stopped" and
                statuses[0]["AvailabilityZone"] == state.writer.availability_zone and
                all(event["Code"] == "instance-retirement" for event in statuses[0].get("Events", [])),
                "SOURCE_RETIREMENT_ACTION_INCOMPATIBLE")
        protection = self.ec2.describe_instance_attribute(InstanceId=identity, Attribute="disableApiTermination")
        require(protection.get("InstanceId") == identity and protection.get("DisableApiTermination", {}).get("Value") is False,
                "SOURCE_TERMINATION_PROTECTED")
        volume = state.writer.data_volume_id
        # By ID, EC2 answers InvalidVolumeModification.NotFound for a volume never modified; a filter lists none.
        modifications = self.ec2.describe_volumes_modifications(Filters=[{"Name": "volume-id", "Values": [volume]}])
        require(not modifications.get("NextToken") and
                all(entry["VolumeId"] == volume and entry["ModificationState"] in {"completed", "failed"}
                    for entry in modifications.get("VolumesModifications", [])), "SOURCE_VOLUME_MODIFICATION_ACTIVE")
        return {"instanceId": identity, "rootVolumeId": state.writer.root_volume_id,
                "dataVolumeId": volume, "stateReason": "Server.ScheduledStop", "address": address(witness.private_ipv4)}

    def candidate(self, state, checkpoint, binding, launch, *, connected):
        """Validate the exact B launch identity and attachment with the expected ENI exposure."""
        self.sources.cloud.scope(binding)
        origin = state.replacement.promotion.candidate
        host = self.sources.source_host(binding, origin)
        require(host and host["State"]["Name"] == "running" and host.get("ClientToken") == launch["launchClientToken"] and
                host.get("ImageId") == binding.image_id and host.get("SubnetId") == binding.subnet_id and
                host.get("IamInstanceProfile", {}).get("Arn") == binding.profile_arn and
                host.get("MetadataOptions", {}).get("HttpTokens") == "required" and not host.get("PublicIpAddress"),
                "PROMOTION_CANDIDATE_IDENTITY_CHANGED")
        interfaces = host.get("NetworkInterfaces", [])
        require(len(interfaces) == 1 and interfaces[0].get("Attachment", {}).get("DeviceIndex") == 0 and
                not interfaces[0].get("Association") and not interfaces[0].get("Ipv6Addresses") and
                interfaces[0]["SubnetId"] == binding.subnet_id, "PROMOTION_CANDIDATE_INTERFACE_CHANGED")
        interface = interfaces[0]
        private = address(host["PrivateIpAddress"])
        current = sorted(group["GroupId"] for group in interface.get("Groups", []))
        management = [binding.management_group_id]
        service = sorted([binding.management_group_id, binding.service_group_id])
        require(current in (management, service) and (connected is None or current == (service if connected else management))
                and sorted(group["GroupId"] for group in host["SecurityGroups"]) == current,
                "PROMOTION_CANDIDATE_NETWORK_CHANGED")
        self.sources.cloud.isolation_group(binding)
        maps = host["BlockDeviceMappings"]
        target = self.sources.cloud.disk(origin.data_volume_id)
        require(target and target["VolumeId"] == origin.data_volume_id and target.get("Encrypted") is True and
                target["VolumeType"] == "gp3" and target["KmsKeyId"] == binding.data_key_arn and
                target["AvailabilityZone"] == binding.availability_zone and target.get("MultiAttachEnabled", False) is False and
                self.sources.cloud.attachment(target, {"instanceId": origin.instance_id, "dataMappings": [
                    value for value in maps if value.get("Ebs", {}).get("VolumeId") == origin.data_volume_id]}) == "attached",
                "PROMOTION_CANDIDATE_STORAGE_CHANGED")
        require(checkpoint["candidateZoneId"] == binding.availability_zone_id, "PROMOTION_CANDIDATE_ZONE_CHANGED")
        return {"instanceId": origin.instance_id, "interfaceId": interface["NetworkInterfaceId"], "address": private,
                "groups": current, "expectedGroups": service}

    def record(self, binding, *, allow_absent=False):
        zone = self.settings["zone_id"]
        info = self.dns.get_hosted_zone(Id=zone)
        hosted = info["HostedZone"]
        require(hosted["Id"].removeprefix("/hostedzone/") == zone and hosted.get("Config", {}).get("PrivateZone") is True
                and hosted["Name"] in {"demo.internal.", HOSTNAME} and
                info.get("VPCs") == [{"VPCRegion": binding.region, "VPCId": binding.vpc_id}], "PRIVATE_DNS_ZONE_UNVERIFIED")
        entries = self.dns.list_resource_record_sets(HostedZoneId=zone, StartRecordName=HOSTNAME, MaxItems="20")
        current = [entry for entry in entries["ResourceRecordSets"] if entry["Name"] == HOSTNAME]
        require(entries.get("NextRecordName") != HOSTNAME, "ACTIVE_SQL_RECORD_CHANGED")
        if not current and allow_absent:
            return None
        require(len(current) == 1 and current[0]["Type"] == "A" and
                set(current[0]) == {"Name", "Type", "TTL", "ResourceRecords"} and
                1 <= current[0]["TTL"] <= 300 and len(current[0]["ResourceRecords"]) == 1,
                "ACTIVE_SQL_RECORD_CHANGED")
        address(current[0]["ResourceRecords"][0]["Value"])
        return current[0]

    def change_dns(self, before, target):
        return self.dns.change_resource_record_sets(HostedZoneId=self.settings["zone_id"], ChangeBatch={
            "Changes": [{"Action": "DELETE", "ResourceRecordSet": before},
                        {"Action": "CREATE", "ResourceRecordSet": target}],
        })["ChangeInfo"]["Id"].removeprefix("/change/")

    def tasks(self):
        cluster, expected = self.settings["cluster"], set(self.settings["services"])
        reply = self.ecs.describe_services(cluster=cluster, services=sorted(expected))
        services = reply["services"]
        require(not reply.get("failures") and {row["serviceArn"] for row in services} == expected,
                "RUNTIME_SERVICES_UNVERIFIED")
        tasks = []
        for row in services:
            count = row["desiredCount"]
            require(row["clusterArn"] == cluster and row["status"] == "ACTIVE" and row["pendingCount"] == 0 and
                    row["runningCount"] == count, "RUNTIME_DEPLOYMENT_IN_PROGRESS")
            if not count:
                continue
            deployments = row["deployments"]
            require(len(deployments) == 1 and deployments[0]["status"] == "PRIMARY" and
                    deployments[0]["rolloutState"] == "COMPLETED" and
                    deployments[0]["taskDefinition"] == row["taskDefinition"], "RUNTIME_DEPLOYMENT_IN_PROGRESS")
            listing = self.ecs.list_tasks(cluster=cluster, serviceName=row["serviceName"], desiredStatus="RUNNING")
            ids = listing["taskArns"]
            require(not listing.get("nextToken") and len(set(ids)) == count <= 10, "RUNTIME_TASK_COUNT_CHANGED")
            inventory = self.ecs.describe_tasks(cluster=cluster, tasks=ids)
            require(not inventory.get("failures") and {task["taskArn"] for task in inventory["tasks"]} == set(ids),
                    "RUNTIME_TASK_INVENTORY_UNVERIFIED")
            for task in inventory["tasks"]:
                require(task["lastStatus"] == "RUNNING" and task["desiredStatus"] == "RUNNING" and
                        task["taskDefinitionArn"] == row["taskDefinition"] and task["clusterArn"] == cluster and
                        task["group"] == "service:" + row["serviceName"], "RUNTIME_TASK_CHANGED")
                entries = [attachment for attachment in task["attachments"] if attachment["type"] == "ElasticNetworkInterface"]
                require(len(entries) == 1 and entries[0]["status"] == "ATTACHED", "RUNTIME_TASK_INTERFACE_UNVERIFIED")
                details = {entry["name"]: entry["value"] for entry in entries[0]["details"]}
                tasks.append({"arn": task["taskArn"], "address": address(details["privateIPv4Address"]),
                              "definition": task["taskDefinitionArn"]})
        require(tasks and len(tasks) <= 16 and len({task["address"] for task in tasks}) == len(tasks),
                "RUNTIME_TASKS_UNVERIFIED")
        return sorted(tasks, key=lambda task: task["arn"])
