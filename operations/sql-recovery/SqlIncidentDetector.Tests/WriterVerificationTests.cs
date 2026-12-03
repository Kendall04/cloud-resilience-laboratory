using System.Text.Json;
using Amazon;
using Amazon.EC2;
using Amazon.EC2.Model;
using Amazon.Runtime;
using Xunit;

namespace SqlIncidentDetector.Tests;

public sealed class WriterVerificationTests
{
    private static readonly Writer Writer = new("i-0123456789abcdef0", "us-east-1a", "bootstrap-primary",
        "vol-0123456789abcdef0", "vol-2123456789abcdef0");
    private static readonly Registry Owned = new(4, Writer, 5, 6, true);
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1800000060);
    private static readonly Signal Ok = new(Outcome.Passed, "sql-query-passed", Now);
    private static readonly WriterApplication Bound = new(Ok, true, true);
    private static readonly ControlPlane Healthy = new("running", Now, Ok, Ok, Ok, Ok, ControlPlane.Unknown.Zone);

    [Fact]
    public async Task RevalidatesTheAcquiredVersionAndChecksForConcurrentChanges()
    {
        var calls = 0;
        var store = new RegistryDouble(Owned, Owned with { Revision = 5 });
        var verifier = new WriterVerification(store, (_, _, _) => { calls++; return Task.FromResult(Bound); },
            (_, _) => Task.FromResult(true), (_, _) => Task.FromResult(Healthy), () => Now);
        var result = await verifier.Run(WireInput(6), CancellationToken.None);
        Assert.False(result.InfrastructureReady);
        Assert.Equal("writer-scope-unconfirmed", result.Sql.Code);
        Assert.Equal(1, calls);

        var obsolete = new WriterVerification(new RegistryDouble(Owned), (_, _, _) => throw new InvalidOperationException(),
            (_, _) => throw new InvalidOperationException(), (_, _) => throw new InvalidOperationException(), () => Now);
        Assert.False((await obsolete.Run(WireInput(5), CancellationToken.None)).InfrastructureReady);
    }

    [Fact]
    public async Task RequiresCurrentMaintenanceAndVolumeEvidenceEvenWhenSqlResponds()
    {
        var bad = new[] { (Healthy, false), (Healthy with { Maintenance = Probe.Unknown("unverified") }, true) };
        foreach (var (status, storage) in bad)
        {
            var verifier = new WriterVerification(new RegistryDouble(Owned, Owned), (_, _, _) => Task.FromResult(Bound),
                (_, _) => Task.FromResult(storage), (_, _) => Task.FromResult(status), () => Now);
            Assert.False((await verifier.Run(WireInput(6), CancellationToken.None)).InfrastructureReady);
        }
    }

    [Fact]
    public async Task PassiveNativeObservationRequiresAnUnownedWriterAndTheOriginalVersion()
    {
        var available = Owned with { Busy = false };
        var verifier = new WriterVerification(new RegistryDouble(available, available),
            (_, _, _) => Task.FromResult(Bound), (_, _) => Task.FromResult(true),
            (_, _) => Task.FromResult(Healthy), () => Now);
        var request = JsonSerializer.SerializeToElement(
            new { writer = Writer, writerGeneration = Owned.Generation, authorityVersion = 6, observeWithoutAuthority = true },
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var current = await verifier.Run(request, CancellationToken.None);
        Assert.True(current.InfrastructureReady);
        Assert.True(current.NativeRecoveryConfigured);
        var busy = new WriterVerification(new RegistryDouble(Owned), (_, _, _) => throw new InvalidOperationException(),
            (_, _) => throw new InvalidOperationException(), (_, _) => throw new InvalidOperationException(), () => Now);
        Assert.False((await busy.Run(request, CancellationToken.None)).InfrastructureReady);
    }

    [Fact]
    public async Task ReadsExactlyTheAuthorizedEncryptedExclusiveDataVolume()
    {
        using var ec2 = new Ec2Double();
        var probe = new Probe(ec2, null!, null!, null!, "", "", "", "", "", null);
        var attachment = new VolumeAttachment
        {
            InstanceId = Writer.InstanceId, State = VolumeAttachmentState.Attached, DeleteOnTermination = false
        };
        var volume = new Volume
        {
            VolumeId = Writer.DataVolumeId, AvailabilityZone = Writer.AvailabilityZone, Encrypted = true,
            VolumeType = VolumeType.Gp3, State = VolumeState.InUse, Attachments = [attachment]
        };
        ec2.Volumes = [volume];
        Assert.True(await probe.VerifyDataVolume(Writer, CancellationToken.None));
        Assert.Equal(new[] { Writer.DataVolumeId }, ec2.Request!.VolumeIds);

        volume.Attachments.Add(new VolumeAttachment { InstanceId = "i-fffffffffffffffff" });
        Assert.False(await probe.VerifyDataVolume(Writer, CancellationToken.None));
        volume.Attachments = [attachment];
        volume.VolumeId = Writer.RootVolumeId;
        Assert.False(await probe.VerifyDataVolume(Writer, CancellationToken.None));
        ec2.Volumes = [];
        Assert.False(await probe.VerifyDataVolume(Writer, CancellationToken.None));
    }

    private static JsonElement WireInput(long version) => JsonSerializer.SerializeToElement(
        new { writer = Writer, writerGeneration = Owned.Generation, authorityVersion = version },
        new JsonSerializerOptions(JsonSerializerDefaults.Web));

    private sealed class RegistryDouble(params Registry[] rows) : IDetectionStore
    {
        private readonly Queue<Registry> items = new(rows);

        public Task<Registry?> GetWriter(DateTimeOffset now, CancellationToken cancellation) =>
            Task.FromResult<Registry?>(items.Dequeue());
        public Task<DetectionState?> GetDetection(CancellationToken cancellation) => throw new InvalidOperationException();
        public Task<bool> TrySave(Registry authority, long? expected, DetectionState state, CancellationToken cancellation) =>
            throw new InvalidOperationException();
    }

    private sealed class Ec2Double() : AmazonEC2Client(new BasicAWSCredentials("local", "local"), RegionEndpoint.USEast1)
    {
        public List<Volume> Volumes = [];
        public DescribeVolumesRequest? Request;

        public override Task<DescribeVolumesResponse> DescribeVolumesAsync(DescribeVolumesRequest request,
            CancellationToken cancellationToken)
        {
            Request = request;
            return Task.FromResult(new DescribeVolumesResponse { Volumes = Volumes });
        }
    }
}
