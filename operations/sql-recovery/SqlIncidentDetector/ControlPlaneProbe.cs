using Amazon.EC2;
using Amazon.EC2.Model;
using Amazon.Runtime;

namespace SqlIncidentDetector;

public sealed class ControlPlaneProbe(IAmazonEC2 ec2, string region, Func<DateTimeOffset> clock)
{
    public async Task<ControlPlane> Observe(Writer writer, CancellationToken cancellation)
    {
        try
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            budget.CancelAfter(TimeSpan.FromSeconds(5));
            var response = await ec2.DescribeInstanceStatusAsync(new DescribeInstanceStatusRequest
            {
                InstanceIds = [writer.InstanceId], IncludeAllInstances = true
            }, budget.Token);
            var matches = response.InstanceStatuses ?? [];
            if (matches.Count != 1 || matches[0].InstanceId != writer.InstanceId ||
                matches[0].AvailabilityZone != writer.AvailabilityZone)
                return ControlPlane.Unknown;

            var value = matches[0];
            var now = clock();
            var system = Check(value.SystemStatus?.Status?.Value, "system", now);
            var guest = Check(value.Status?.Status?.Value, "guest", now);
            var storage = Check(value.AttachedEbsStatus?.Status?.Value, "storage", now);
            var maintenance = ReadMaintenance(value.Events, now);
            var zone = system.Outcome == Outcome.Failed || guest.Outcome == Outcome.Failed
                ? await ReadZone(writer.AvailabilityZone, cancellation) : ControlPlane.Unknown.Zone;
            return new(value.InstanceState?.Name?.Value, now, system, guest, storage, maintenance, zone);
        }
        catch (Exception error) when (error is AmazonServiceException or HttpRequestException or OperationCanceledException)
        {
            return ControlPlane.Unknown;
        }
    }

    private async Task<Signal> ReadZone(string name, CancellationToken cancellation)
    {
        try
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            budget.CancelAfter(TimeSpan.FromSeconds(3));
            var response = await ec2.DescribeAvailabilityZonesAsync(new DescribeAvailabilityZonesRequest
            {
                ZoneNames = [name]
            }, budget.Token);
            var zones = response.AvailabilityZones ?? [];
            if (zones.Count != 1 || zones[0].ZoneName != name || zones[0].RegionName != region)
                return ControlPlane.Unknown.Zone;
            return zones[0].State?.Value switch
            {
                "impaired" or "unavailable" => new(Outcome.Failed, "zone-impaired-or-unavailable", clock()),
                "available" => new(Outcome.Passed, "zone-available", clock()),
                _ => ControlPlane.Unknown.Zone
            };
        }
        catch (Exception error) when (error is AmazonServiceException or HttpRequestException or OperationCanceledException)
        {
            return ControlPlane.Unknown.Zone;
        }
    }

    private static Signal ReadMaintenance(List<InstanceStatusEvent>? events, DateTimeOffset now)
    {
        foreach (var item in events ?? [])
        {
            if (item.Description is { } description && (description.StartsWith("[Completed]", StringComparison.Ordinal) ||
                description.StartsWith("[Canceled]", StringComparison.Ordinal)))
                continue;
            if (item.NotAfter is { } end && end.ToUniversalTime() < now.UtcDateTime)
                continue;
            if (item.NotBefore is { } start && start.ToUniversalTime() > now.AddMinutes(5).UtcDateTime)
                continue;
            return new(Outcome.Failed, "ec2-maintenance-window", now);
        }
        return new(Outcome.Passed, "no-near-term-ec2-maintenance", now);
    }

    private static Signal Check(string? status, string name, DateTimeOffset at) => status switch
    {
        "ok" => new(Outcome.Passed, name + "-status-ok", at),
        "impaired" => new(Outcome.Failed, name + "-status-impaired", at),
        "initializing" => Probe.Unknown(name + "-status-initializing"),
        _ => Probe.Unknown(name + "-status-unconfirmed")
    };
}
