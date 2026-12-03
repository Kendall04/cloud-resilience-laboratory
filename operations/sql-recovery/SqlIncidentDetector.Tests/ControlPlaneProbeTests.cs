using Amazon;
using Amazon.EC2;
using Amazon.EC2.Model;
using Amazon.Runtime;
using Xunit;

namespace SqlIncidentDetector.Tests;

public sealed class ControlPlaneProbeTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-26T10:00:00Z");
    private static readonly Writer Writer = new("i-0123456789abcdef0", "us-east-1a", "bootstrap-primary", "vol-0123456789abcdef0", "vol-2123456789abcdef0");

    [Fact]
    public async Task DescribesOnlyTheWriterAndOnlyLooksAtItsZoneIfAHostCheckFails()
    {
        using var client = new FakeEc2();
        var probe = new ControlPlaneProbe(client, "us-east-1", () => Now);
        var healthy = await probe.Observe(Writer, CancellationToken.None);
        Assert.Equal(Writer.InstanceId, Assert.Single(client.InstanceRequest!.InstanceIds));
        Assert.True(client.InstanceRequest.IncludeAllInstances);
        Assert.Equal(Outcome.Passed, healthy.System.Outcome);
        Assert.Null(client.ZoneRequest);
        Assert.Equal(Outcome.Passed, healthy.Maintenance.Outcome);

        client.Instance.SystemStatus.Status = SummaryStatus.Impaired;
        client.Instance.Events = [new() { NotBefore = Now.AddMinutes(2).UtcDateTime }];
        var degraded = await probe.Observe(Writer, CancellationToken.None);
        Assert.Equal(Writer.AvailabilityZone, Assert.Single(client.ZoneRequest!.ZoneNames));
        Assert.Equal(Outcome.Failed, degraded.System.Outcome);
        Assert.Equal(Outcome.Failed, degraded.Zone.Outcome);
        Assert.Equal(Outcome.Failed, degraded.Maintenance.Outcome);
    }

    [Fact]
    public async Task ForeignMetadataAndMissingStatusAreUnknown()
    {
        using var client = new FakeEc2();
        var probe = new ControlPlaneProbe(client, "us-east-1", () => Now);
        client.Instance.AttachedEbsStatus = null;
        Assert.Equal(Outcome.Unknown, (await probe.Observe(Writer, CancellationToken.None)).Storage.Outcome);
        client.Instance.AvailabilityZone = "us-east-1b";
        Assert.Equal(ControlPlane.Unknown, await probe.Observe(Writer, CancellationToken.None));
    }

    private sealed class FakeEc2() : AmazonEC2Client(new BasicAWSCredentials("offline-test", "offline-test"), RegionEndpoint.USEast1)
    {
        public readonly InstanceStatus Instance = new()
        {
            InstanceId = Writer.InstanceId, AvailabilityZone = Writer.AvailabilityZone,
            InstanceState = new() { Name = InstanceStateName.Running },
            SystemStatus = new() { Status = SummaryStatus.Ok },
            Status = new() { Status = SummaryStatus.Ok },
            AttachedEbsStatus = new() { Status = SummaryStatus.Ok }
        };
        public DescribeInstanceStatusRequest? InstanceRequest;
        public DescribeAvailabilityZonesRequest? ZoneRequest;

        public override Task<DescribeInstanceStatusResponse> DescribeInstanceStatusAsync(
            DescribeInstanceStatusRequest request, CancellationToken cancellationToken)
        {
            InstanceRequest = request;
            return Task.FromResult(new DescribeInstanceStatusResponse { InstanceStatuses = [Instance] });
        }

        public override Task<DescribeAvailabilityZonesResponse> DescribeAvailabilityZonesAsync(
            DescribeAvailabilityZonesRequest request, CancellationToken cancellationToken)
        {
            ZoneRequest = request;
            return Task.FromResult(new DescribeAvailabilityZonesResponse
            {
                AvailabilityZones = [new() { ZoneName = Writer.AvailabilityZone, RegionName = "us-east-1",
                    State = AvailabilityZoneState.Unavailable }]
            });
        }
    }
}
