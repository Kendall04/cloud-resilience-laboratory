using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Amazon.CloudWatch;
using Amazon.CloudWatch.Model;
using Microsoft.Data.SqlClient;
using Xunit;

namespace SqlIncidentDetector.Tests;

public sealed class DetectionTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-11-24T10:00:00Z");
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);
    private static readonly Writer Primary = new("i-0123456789abcdef0", "us-east-1a", "bootstrap-primary", "vol-0123456789abcdef0", "vol-2123456789abcdef0");
    private static readonly Writer Replacement = new("i-1123456789abcdef0", "us-east-1b", "bootstrap-replacement", "vol-1123456789abcdef0", "vol-3123456789abcdef0");
    private static readonly Registry Registered = new(1, Primary, 1, 0, false);
    private static readonly Signal Unknown = new(Outcome.Unknown, "unavailable");
    private static readonly Detector Detector = new("111122223333", "us-east-1", "dev", Minute, 2);

    private static Evidence Evidence(DateTimeOffset time, Outcome sql = Outcome.Failed,
        Signal? system = null, Signal? readiness = null, Signal? kms = null) =>
        new(new(sql, "sql-sample", time), system ?? Unknown, Unknown, Unknown, readiness ?? Unknown, kms ?? Unknown);

    private static DetectionState Observe(DetectionState? previous, int minutes, Outcome sql = Outcome.Failed,
        Signal? system = null, Signal? ready = null, Signal? kms = null, Registry? writer = null)
    {
        var slot = Start.AddMinutes(minutes);
        return Detector.Advance(writer ?? Registered, previous, slot, slot.AddSeconds(4),
            Evidence(slot.AddSeconds(2), sql, system, ready, kms));
    }

    [Fact]
    public void NeedsTwoConsecutiveMatchingFailuresAndRearmsAfterSuccess()
    {
        var first = Observe(null, 0);
        Assert.Null(first.Incident);
        var second = Observe(first, 1);
        Assert.NotNull(second.Incident);
        Assert.Equal(first.LastFailure, second.Incident!.FirstObservedAt);
        Assert.Equal(Primary, second.Incident.Writer);
        Assert.Equal(1, second.Incident.WriterGeneration);
        Assert.Equal(second.Incident.IncidentId, Observe(second, 2).Incident!.IncidentId);

        var healthy = Observe(second, 2, Outcome.Passed);
        Assert.Null(healthy.Incident);
        var third = Observe(Observe(healthy, 3), 4);
        Assert.NotEqual(second.Incident.IncidentId, third.Incident!.IncidentId);
    }

    [Fact]
    public void TransientUnknownAndMissingScheduleBreakTheStreak()
    {
        var first = Observe(null, 0);
        var unknown = Observe(first, 1, Outcome.Unknown);
        Assert.Equal(Outcome.Unknown, unknown.Outcome);
        Assert.Null(Observe(unknown, 2).Incident);
        var gap = Observe(first, 2);
        Assert.Equal(1, gap.Count);
        Assert.Null(gap.Incident);
        Assert.Null(Observe(Observe(first, 1, Outcome.Passed), 2).Incident);
    }

    [Fact]
    public void NewGenerationOrAuthorityVersionDoesNotInheritFailures()
    {
        var old = Observe(null, 0);
        var replacement = new Registry(3, Replacement, 2, 1, false);
        var priorOperation = Registered with { Revision = 3, AuthorityVersion = 1 };
        Assert.Null(Observe(old, 1, writer: replacement).Incident);
        Assert.Null(Observe(old, 1, writer: priorOperation).Incident);
        Assert.Equal(2, Observe(Observe(old, 1, writer: replacement), 2, writer: replacement).Incident!.WriterGeneration);
    }

    [Fact]
    public void SqlSuccessContradictsAnEc2WarningAndEcsSignalsCannotTrigger()
    {
        var failed = new Signal(Outcome.Failed, "failed", Start);
        var conflict = Observe(null, 0, Outcome.Passed, system: failed);
        Assert.Equal(Outcome.Unknown, conflict.Outcome);
        Assert.Null(Observe(conflict, 1, Outcome.Passed, system: failed).Incident);
        var ecsOnly = Observe(null, 0, Outcome.Unknown, ready: failed, kms: failed);
        Assert.Equal(Outcome.Unknown, ecsOnly.Outcome);
        Assert.Null(Observe(ecsOnly, 1, Outcome.Unknown, ready: failed, kms: failed).Incident);
        Assert.Equal(Outcome.Passed, Observe(null, 0, Outcome.Passed, kms: failed).Outcome);
    }

    [Fact]
    public void RepeatedEc2DatapointRemainsOneFailure()
    {
        var metric = new Signal(Outcome.Failed, "status-check-failed", Start.AddMinutes(-1));
        var first = Observe(null, 0, Outcome.Unknown, system: metric);
        var duplicate = Observe(first, 1, Outcome.Unknown, system: metric);
        Assert.Equal(1, duplicate.Count);
        Assert.Null(duplicate.Incident);
        var latest = Observe(duplicate, 2, Outcome.Unknown, system: metric with { ObservedAt = Start });
        Assert.Equal("ec2-system", latest.Incident?.Trigger);
    }

    [Fact]
    public void CloudWatchMissingPartialStaleAndInvalidValuesAreUnknown()
    {
        var end = Start.AddMinutes(3);
        var point = new MetricDataResult
        {
            StatusCode = StatusCode.Complete, Values = [0, 1],
            Timestamps = [Start.UtcDateTime, Start.AddMinutes(2).UtcDateTime]
        };
        Assert.Equal(Outcome.Unknown, Probe.InterpretMetric(null, Start, end).Outcome);
        Assert.Equal(Outcome.Unknown, Probe.InterpretMetric(point, end, end.AddMinutes(1)).Outcome);
        Assert.Equal(Outcome.Failed, Probe.InterpretMetric(point, Start, end).Outcome);
        point.StatusCode = StatusCode.PartialData;
        Assert.Equal(Outcome.Unknown, Probe.InterpretMetric(point, Start, end).Outcome);
        point.StatusCode = StatusCode.Complete;
        point.Values = [0, 2];
        Assert.Equal(Outcome.Unknown, Probe.InterpretMetric(point, Start, end).Outcome);
    }

    [Fact]
    public void OnlyAPositiveEc2StateForTheExactScopedInstanceIsAStoppedWriter()
    {
        const string vpc = "vpc-1234567890abcdef0";
        var observed = new Amazon.EC2.Model.Instance
        {
            InstanceId = Primary.InstanceId, VpcId = vpc, Placement = new() { AvailabilityZone = "us-east-1a" },
            Tags = [new() { Key = "Environment", Value = "dev" }, new() { Key = "Project", Value = "demo" },
                new() { Key = "Role", Value = "sql" }, new() { Key = "SqlProvisioningId", Value = Primary.ProvisioningId }],
            State = new() { Name = Amazon.EC2.InstanceStateName.Stopped }
        };
        Assert.Null(Probe.InterpretDescription(null, Primary, vpc, Start).Stopped);
        Assert.Null(Probe.InterpretDescription(observed, Replacement, vpc, Start).Stopped);
        Assert.Equal("writer-ec2-stopped", Probe.InterpretDescription(observed, Primary, vpc, Start).Stopped!.Code);
        observed.StateReason = new() { Code = "Client.UserInitiatedShutdown" };
        Assert.Equal("writer-ec2-stopped-by-request", Probe.InterpretDescription(observed, Primary, vpc, Start).Stopped!.Code);
        observed.StateReason.Code = "Server.InternalError";
        Assert.Equal("writer-ec2-stopped-unexpectedly", Probe.InterpretDescription(observed, Primary, vpc, Start).Stopped!.Code);
        observed.State.Name = Amazon.EC2.InstanceStateName.Terminated;
        observed.VpcId = null;  // EC2 omits the VPC of a terminated instance.
        Assert.Equal("writer-ec2-terminated", Probe.InterpretDescription(observed, Primary, vpc, Start).Stopped!.Code);
        observed.State.Name = Amazon.EC2.InstanceStateName.ShuttingDown;  // ...and while it shuts down.
        Assert.Equal("writer-ec2-shutting-down", Probe.InterpretDescription(observed, Primary, vpc, Start).Stopped!.Code);
        observed.State.Name = Amazon.EC2.InstanceStateName.Terminated;
        observed.VpcId = "vpc-0000000000000000f";
        Assert.Null(Probe.InterpretDescription(observed, Primary, vpc, Start).Stopped);
        observed.VpcId = vpc;
        observed.State.Name = Amazon.EC2.InstanceStateName.Pending;
        var pending = Probe.InterpretDescription(observed, Primary, vpc, Start);
        Assert.Null(pending.Address);
        Assert.Null(pending.Stopped);

        observed.State.Name = Amazon.EC2.InstanceStateName.Running;
        observed.RootDeviceName = "/dev/sda1";
        observed.PrivateIpAddress = "10.0.1.100";
        observed.BlockDeviceMappings = [
            new() { DeviceName = observed.RootDeviceName, Ebs = new() { VolumeId = Primary.RootVolumeId } },
            new() { DeviceName = "/dev/sdf", Ebs = new() { VolumeId = Primary.DataVolumeId,
                Status = Amazon.EC2.AttachmentStatus.Attached, DeleteOnTermination = false } }
        ];
        Assert.NotNull(Probe.InterpretDescription(observed, Primary, vpc, Start).Address);
        Assert.Null(Probe.InterpretDescription(observed, Primary with { ProvisioningId = "other" }, vpc, Start).Address);
        Assert.Null(Probe.InterpretDescription(observed, Primary with { DataVolumeId = Replacement.DataVolumeId }, vpc, Start).Address);
        observed.BlockDeviceMappings[1].Ebs.DeleteOnTermination = true;
        Assert.Null(Probe.InterpretDescription(observed, Primary, vpc, Start).Address);
    }

    [Fact]
    public void ReadinessKeepsDatabaseAndKmsSeparate()
    {
        using var report = JsonDocument.Parse("""
            {"status":"Unhealthy","checks":[{"name":"database","status":"Healthy"},
            {"name":"kms","status":"Unhealthy","description":"do not propagate this"}]}
            """);
        var (db, kms) = Probe.InterpretReadiness(report.RootElement);
        Assert.Equal(Outcome.Passed, db.Outcome);
        Assert.Equal(Outcome.Failed, kms.Outcome);
        Assert.Equal("ready-check-unhealthy", kms.Code);
    }

    [Fact]
    public void SqlUsesFreshStrictTlsConnectionAndTreatsTimeoutAsUnknown()
    {
        var configured = new SqlConnectionStringBuilder(Probe.ConnectionSettings(
            IPAddress.Parse("10.0.3.15"), "sql.demo.internal", "demodb", "unit-test"));
        Assert.Equal("tcp:10.0.3.15,1433", configured.DataSource);
        Assert.Equal("sql.demo.internal", configured.HostNameInCertificate);
        Assert.Equal(SqlConnectionEncryptOption.Mandatory, configured.Encrypt);
        Assert.False(configured.TrustServerCertificate);
        Assert.False(configured.Pooling);
        Assert.Equal(0, configured.ConnectRetryCount);
        Assert.Equal("sql_health_probe", configured.UserID);
        Assert.Equal(Outcome.Unknown, Probe.InterpretSqlError(new TimeoutException(), Start).Outcome);
        Assert.Equal(Outcome.Unknown, Probe.InterpretSqlError(new UnauthorizedAccessException(), Start).Outcome);
        Assert.Equal(Outcome.Failed, Probe.InterpretSqlError(new SocketException((int)SocketError.ConnectionRefused), Start).Outcome);
        Assert.Equal("tls-handshake-failed", Probe.InterpretSqlError(new AuthenticationException(), Start).Code);
    }

    [Fact]
    public async Task RealClientRefusalOnAClosedPortIsConnectionRefused()
    {
        // A service start is admitted only for connection-refused or sql-timeout: classify what the real client
        // raises for a stopped SQL Server. On Linux SqlClient hides the refusal, so the probe confirms it over TCP.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var settings = new SqlConnectionStringBuilder(Probe.ConnectionSettings(
            IPAddress.Loopback, "sql.demo.internal", "demodb", "unit-test")) { DataSource = $"tcp:127.0.0.1,{port}" };
        await using var connection = new SqlConnection(settings.ConnectionString);
        var error = await Assert.ThrowsAnyAsync<Exception>(() => connection.OpenAsync());
        var signal = await Probe.ClassifySqlFailure(error, IPAddress.Loopback, port, CancellationToken.None);
        Assert.Equal(new[] { "Failed", "connection-refused" }, new[] { signal.Outcome.ToString(), signal.Code });

        // A listener that accepts the connection keeps an unexplained client failure unconfirmed.
        var open = new TcpListener(IPAddress.Loopback, 0);
        open.Start();
        try
        {
            var listening = ((IPEndPoint)open.LocalEndpoint).Port;
            var unexplained = new SqlExceptionFree();
            var kept = await Probe.ClassifySqlFailure(unexplained, IPAddress.Loopback, listening, CancellationToken.None);
            Assert.Equal("sql-observation-unconfirmed", kept.Code);
        }
        finally
        {
            open.Stop();
        }
    }

    private sealed class SqlExceptionFree() : InvalidOperationException("unexplained client failure");

    [Fact]
    public void ScheduleMustMatchTheExactRuleAccountAndRegion()
    {
        const string rule = "arn:aws:events:us-east-1:111122223333:rule/detector";
        using var ev = JsonDocument.Parse("""
            {"source":"aws.events","detail-type":"Scheduled Event","account":"111122223333",
            "region":"us-east-1","resources":["arn:aws:events:us-east-1:111122223333:rule/detector"],
            "time":"2026-11-24T10:00:00Z"}
            """);
        Assert.True(Function.TrySchedule(ev.RootElement, "111122223333", "us-east-1", rule, out var time));
        Assert.Equal(Start, time);
        Assert.False(Function.TrySchedule(ev.RootElement, "wrong-account", "us-east-1", rule, out _));
        Assert.False(Function.TrySchedule(ev.RootElement, "111122223333", "us-east-1", rule + "-old", out _));
    }

    [Fact]
    public async Task DuplicateSlotsDoNotProbeOrPublishAgainAfterAcknowledgement()
    {
        var fixture = new RunnerFixture();
        Assert.Equal("failed", (await fixture.Check(0)).Status);
        Assert.Equal("duplicate-schedule-slot", (await fixture.Check(0)).Status);
        Assert.Equal("incident-published", (await fixture.Check(1)).Status);
        Assert.Equal("duplicate-schedule-slot", (await fixture.Check(1)).Status);
        Assert.Equal("older-schedule-slot", (await fixture.Check(0, receiptMinute: 1)).Status);
        Assert.Equal(2, fixture.Probes);
        Assert.Single(fixture.Events);
    }

    [Fact]
    public async Task PublishFailureKeepsStableIncidentIdAndCanRetryOnLaterFreshEvidence()
    {
        var fixture = new RunnerFixture { PublishSuccess = false };
        await fixture.Check(0);
        Assert.Equal("incident-publication-unconfirmed", (await fixture.Check(1)).Status);
        var id = fixture.Events.Single().IncidentId;
        fixture.PublishSuccess = true;
        Assert.Equal("failed", (await fixture.Check(8)).Status);
        Assert.Equal("incident-published", (await fixture.Check(9)).Status);
        Assert.Equal(id, fixture.Events.Last().IncidentId);
        Assert.Single(fixture.Events.Select(x => x.IncidentId).Distinct());
    }

    [Fact]
    public async Task LostPublishAcknowledgementRetainsTheSameIncidentIdentity()
    {
        var fixture = new RunnerFixture();
        await fixture.Check(0);
        fixture.Store.RejectAcknowledgement = true;
        Assert.Equal("incident-acknowledgement-unconfirmed", (await fixture.Check(1)).Status);
        fixture.Store.RejectAcknowledgement = false;
        Assert.Equal("incident-published", (await fixture.Check(1)).Status);
        Assert.Equal(2, fixture.Events.Count);
        Assert.Single(fixture.Events.Select(x => x.IncidentId).Distinct());
    }

    [Fact]
    public async Task OldWriterIsSuppressedAtTheStoreAndBeforePublishing()
    {
        var fixture = new RunnerFixture();
        await fixture.Check(0);
        fixture.AfterProbe = () => fixture.Store.Writer = new(7, Replacement, 2, 2, false);
        Assert.Equal("writer-or-slot-changed", (await fixture.Check(1)).Status);
        Assert.Empty(fixture.Events);

        fixture = new RunnerFixture();
        await fixture.Check(0);
        fixture.Store.AfterSave = () => fixture.Store.Writer = Registered with { Revision = 2, Busy = true };
        Assert.Equal("writer-or-slot-changed", (await fixture.Check(1)).Status);
        Assert.Empty(fixture.Events);
    }

    [Fact]
    public async Task InitializingRecoveryAndDelayedEventsSkipTheProbe()
    {
        var fixture = new RunnerFixture();
        fixture.Store.Writer = null;
        Assert.Equal("writer-not-registered", (await fixture.Check(0)).Status);
        fixture.Store.Writer = Registered with { Busy = true };
        Assert.Equal("writer-recovery-in-progress", (await fixture.Check(1)).Status);
        fixture.Store.Writer = Registered;
        Assert.Equal("schedule-out-of-window", (await fixture.Check(2, receiptMinute: 4)).Status);
        Assert.Equal(0, fixture.Probes);
        Assert.Empty(fixture.Events);
    }

    [Fact]
    public async Task PersistentTimeoutsPublishOneInvestigationEvent()
    {
        var fixture = new RunnerFixture { TimeOut = true };
        Assert.Equal("unknown", (await fixture.Check(0)).Status);
        Assert.Equal("unknown", (await fixture.Check(1)).Status);
        Assert.Empty(fixture.Events);
        Assert.Equal("incident-published", (await fixture.Check(2)).Status);
        Assert.Equal(IncidentKind.PersistentUnknown, fixture.Events.Single().Kind);
        Assert.Equal("persistent-unknown", fixture.Events.Single().Trigger);
        Assert.Equal("unknown", (await fixture.Check(3)).Status);
        Assert.Single(fixture.Events);
    }

    private sealed class RunnerFixture
    {
        public readonly FakeStore Store = new();
        public readonly List<Incident> Events = [];
        public int Probes;
        public bool PublishSuccess = true;
        public bool TimeOut;
        public Action? AfterProbe;
        private DateTimeOffset now;
        private readonly CheckRunner runner;

        public RunnerFixture() => runner = new(Store, Detector,
            (_, _) =>
            {
                Probes++;
                AfterProbe?.Invoke();
                return Task.FromResult(TimeOut
                    ? Evidence(now) with { Sql = Probe.Unknown("sql-timeout") } : Evidence(now));
            },
            (incident, _) =>
            {
                Events.Add(incident);
                return Task.FromResult(PublishSuccess);
            },
            () => now, Minute);

        public Task<CheckResult> Check(int minute, int? receiptMinute = null)
        {
            now = Start.AddMinutes(receiptMinute ?? minute).AddSeconds(2);
            return runner.Check(Start.AddMinutes(minute), CancellationToken.None);
        }
    }

    private sealed class FakeStore : IDetectionStore
    {
        public Registry? Writer = Registered;
        public DetectionState? State;
        public Action? AfterSave;
        public bool RejectAcknowledgement;

        public Task<Registry?> GetWriter(DateTimeOffset now, CancellationToken cancellation) => Task.FromResult(Writer);
        public Task<DetectionState?> GetDetection(CancellationToken cancellation) => Task.FromResult(State);
        public Task<bool> TrySave(Registry authority, long? expected, DetectionState state, CancellationToken cancellation)
        {
            if (authority != Writer || expected != State?.Revision || (state.Published && RejectAcknowledgement))
                return Task.FromResult(false);
            State = state;
            AfterSave?.Invoke();
            return Task.FromResult(true);
        }
    }
}
