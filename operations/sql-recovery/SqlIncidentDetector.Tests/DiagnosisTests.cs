using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace SqlIncidentDetector.Tests;

public sealed class DiagnosisTests
{
    private const string Account = "111122223333";
    private const string Region = "us-east-1";
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-11-26T10:00:00Z");
    private static readonly Writer Primary = new("i-0123456789abcdef0", "us-east-1a", "bootstrap-primary", "vol-0123456789abcdef0", "vol-2123456789abcdef0");
    private static readonly Registry Registered = new(10, Primary, 2, 3, false);
    private static readonly Signal Pass = new(Outcome.Passed, "pass", Start);
    private static readonly Signal Fail = new(Outcome.Failed, "failure", Start);
    private static readonly Signal Unknown = Probe.Unknown("unavailable");
    private static readonly Evidence NoSql = new(Probe.Unknown("sql-timeout"), Unknown, Unknown, Unknown, Unknown, Unknown);
    private static readonly ControlPlane Healthy = new("running", Start, Pass, Pass, Pass, Pass, Unknown);
    private static readonly HostObservation Stopped = new(SqlServiceState.Stopped, BackupState.Idle, Start, null, null, true, true);
    private static readonly HostEvidence Host = new("demo-dev-sql-host-observation", "2");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    private static DiagnosisDecision Assess(Evidence? evidence = null, ControlPlane? ec2 = null,
        HostObservation? host = null, Signal? ssm = null) =>
        Diagnosis.Classify(new(evidence ?? NoSql, ec2 ?? Healthy, ssm ?? Unknown, host ?? HostObservation.Unknown));

    [Fact]
    public void FreshSqlRecoversATransientButIndependentKmsDoesNotResolveIt()
    {
        var healthySql = NoSql with { Sql = Pass, EcsDatabase = Pass };
        Assert.Equal(FailureClass.TransientResolved, Assess(healthySql).Classification);
        var kms = Assess(healthySql with { EcsKms = Fail });
        Assert.Equal(FailureClass.KmsDependency, kms.Classification);
        Assert.Equal(Strategy.InvestigateKms, kms.Strategy);
        Assert.Equal(FailureClass.Unknown, Assess(NoSql with { EcsKms = Fail }).Classification);
    }

    [Fact]
    public void ContradictionsCannotRecommendRestartOrReplacement()
    {
        Assert.Equal(FailureClass.Contradictory, Assess(NoSql with { Sql = Pass }, host: Stopped).Classification);
        Assert.Equal(FailureClass.Contradictory,
            Assess(NoSql with { Sql = Pass }, Healthy with { Storage = Fail }).Classification);
        Assert.Equal(FailureClass.Contradictory,
            Assess(NoSql with { Ec2System = Pass }, Healthy with { System = Fail }).Classification);
        Assert.Equal(FailureClass.Contradictory, Assess(host: Stopped, ssm: Fail).Classification);
        Assert.Equal(FailureClass.Contradictory, Assess(
            NoSql with { Ec2Instance = Fail with { Code = "writer-ec2-terminated" } }).Classification);
    }

    [Fact]
    public void StoppedSqlNeedsPositiveHostHealthAndQuiescence()
    {
        Assert.Equal(Strategy.StartSqlOnExistingInstance, Assess(host: Stopped).Strategy);
        foreach (var backup in new[] { BackupState.Running, BackupState.Inhibited, BackupState.Uncertain })
            Assert.Equal(FailureClass.ProtectedOperation, Assess(host: Stopped with { Backup = backup }).Classification);
        Assert.Equal(FailureClass.ProtectedOperation, Assess(ec2: Healthy with { Maintenance = Fail }, host: Stopped).Classification);
        Assert.Equal(Strategy.ReviewEvidence, Assess(host: Stopped with { Backup = BackupState.Unknown }).Strategy);
        Assert.Equal(Strategy.ReviewEvidence, Assess(host: Stopped with { StorageVerified = false }).Strategy);
        Assert.Equal(Strategy.ReviewEvidence, Assess(host: Stopped with { ServiceJobIdle = false }).Strategy);
        Assert.Equal(Strategy.ReviewEvidence, Assess(ec2: Healthy with { Storage = Unknown }, host: Stopped).Strategy);
        Assert.Equal(Strategy.ReviewEvidence, Assess(NoSql with { Sql = Fail with { Code = "connection-refused" } }).Strategy);
    }

    [Theory]
    [InlineData("stopped", FailureClass.InstanceStopped, Strategy.ReviewExistingInstance)]
    [InlineData("shutting-down", FailureClass.InstanceTerminating, Strategy.ReviewExistingInstance)]
    [InlineData("terminated", FailureClass.InstanceTerminated, Strategy.EvaluateReplacement)]
    public void OnlyCorroboratedTerminalEc2StatePermitsEvaluatingReplacement(
        string state, FailureClass failure, Strategy strategy)
    {
        var direct = NoSql with
        {
            Ec2Instance = new(Outcome.Failed, "writer-ec2-" + state, Start)
        };
        var current = ControlPlane.Unknown with { Lifecycle = state };
        var decision = Assess(direct, current);
        Assert.Equal(failure, decision.Classification);
        Assert.Equal(strategy, decision.Strategy);
        if (state == "terminated")
        {
            Assert.Contains("source-isolation-unverified", decision.Blockers);
            Assert.Contains("recovery-point-unverified", decision.Blockers);
            Assert.Equal(Strategy.ReviewEvidence, Assess(direct, ControlPlane.Unknown).Strategy);
        }
        Assert.Equal(Strategy.ReviewEvidence,
            Assess(NoSql with { Sql = Probe.Unknown("writer-identity-unverified") }, current).Strategy);
    }

    [Fact]
    public void RetiredWriterRequiresCorroboratedStopAndNoOutstandingMaintenance()
    {
        var retired = NoSql with { Ec2Instance = new(Outcome.Failed, "writer-ec2-retired", Start) };
        var stopped = ControlPlane.Unknown with { Lifecycle = "stopped", Maintenance = Pass };
        Assert.Equal(Strategy.EvaluateRetiredWriter, Assess(retired, stopped).Strategy);
        Assert.Equal(Strategy.WaitForProtectedOperation, Assess(retired, stopped with { Maintenance = Fail }).Strategy);
        Assert.Equal(Strategy.ReviewExistingInstance, Assess(retired, stopped with { Maintenance = Unknown }).Strategy);
    }

    [Fact]
    public void GeographicalStorageAndGuestSignalsRemainDistinct()
    {
        Assert.Equal(FailureClass.StorageImpaired, Assess(ec2: Healthy with { Storage = Fail }).Classification);
        Assert.Equal(FailureClass.GuestImpaired, Assess(ec2: Healthy with { Guest = Fail }).Classification);
        Assert.Equal(FailureClass.Ec2SystemImpaired, Assess(ec2: Healthy with { System = Fail }).Classification);
        Assert.Equal(FailureClass.PossibleAvailabilityZoneImpact,
            Assess(ec2: Healthy with { System = Fail, Zone = Fail }).Classification);
        Assert.Equal(FailureClass.Unknown, Assess(ec2: Healthy with { Zone = Fail }).Classification);
    }

    [Fact]
    public void GuestRebootRequiresGuestOnlyImpairmentAndFreshHostBinding()
    {
        var guestOnly = Healthy with { Guest = Fail, Zone = Pass };
        var local = Stopped with { BootId = "a1234567-89ab-4def-8123-0123456789ab" };
        var symptoms = NoSql with { Ec2Instance = Fail };
        Assert.Equal(Strategy.RebootGuest, Assess(symptoms, guestOnly, local).Strategy);
        Assert.Equal(Strategy.InvestigateGuest, Assess(symptoms, guestOnly, local with { BootId = null }).Strategy);
        Assert.Equal(Strategy.InvestigateGuest, Assess(symptoms, guestOnly, local with { SqlService = SqlServiceState.Running }).Strategy);
        Assert.Equal(Strategy.WaitForNativeEc2Recovery, Assess(symptoms, guestOnly with { System = Fail }, local).Strategy);
        Assert.Equal(FailureClass.ProtectedOperation, Assess(symptoms, guestOnly with { Maintenance = Fail }, local).Classification);
    }

    [Fact]
    public void DependenciesDoNotBecomeComputeFailure()
    {
        Assert.Equal(FailureClass.Tls, Assess(NoSql with { Sql = new(Outcome.Failed, "tls-handshake-failed", Start) }).Classification);
        Assert.Equal(FailureClass.Credentials,
            Assess(NoSql with { Sql = Probe.Unknown("sql-login-rejected") }).Classification);
        Assert.Equal(FailureClass.SsmUnavailable, Assess(ssm: Fail).Classification);
        Assert.Equal(FailureClass.Connectivity, Assess(host: Stopped with { SqlService = SqlServiceState.Running }).Classification);
    }

    [Fact]
    public async Task AdmissionChecksIdentityGenerationAuthorityAndFreshnessBeforeAnyObservation()
    {
        var fixture = new Fixture();
        var expected = await fixture.Run(operation: DiagnosisRunner.Admit);
        Assert.Equal(Disposition.CollectEvidence, expected.Disposition);
        Assert.Equal(Host.Command(IncidentFor(), 1), expected.HostCommand);
        Assert.Equal(Start.UtcDateTime.AddMinutes(3).AddSeconds(15), expected.HostDispatchBefore);
        Assert.Equal(0, fixture.ProbeCalls);

        foreach (var different in new[]
        {
            Registered with { Writer = Primary with { RootVolumeId = "vol-1123456789abcdef0" } },
            Registered with { Generation = Registered.Generation + 1 },
            Registered with { AuthorityVersion = Registered.AuthorityVersion + 1 }
        })
        {
            fixture.Store.Registry = _ => different;
            Assert.Equal(Disposition.Rejected, (await fixture.Run()).Disposition);
        }

        fixture.Now = Start.AddMinutes(5);
        var before = fixture.Store.Reads;
        var expired = await fixture.Run();
        Assert.Equal(Disposition.Rejected, expired.Disposition);
        Assert.Equal(IncidentFor().IncidentId, expired.IncidentId);
        Assert.Contains("incident-expired", expired.Blockers);
        Assert.Equal(before, fixture.Store.Reads);
        Assert.Equal(0, fixture.ProbeCalls);
    }

    [Fact]
    public async Task AdmissionSkipsRemoteObservationNearDeadline()
    {
        var fixture = new Fixture { Now = Start.AddMinutes(3).AddSeconds(6) };
        var result = await fixture.Run(operation: DiagnosisRunner.Admit);
        Assert.Equal(Disposition.CollectEvidence, result.Disposition);
        Assert.Null(result.HostCommand);
        Assert.Equal(Start.AddMinutes(4), result.RetryUntil);
    }

    [Fact]
    public async Task AuthorityChangeDuringReadbacksRejectsTheResult()
    {
        var fixture = new Fixture();
        fixture.Store.Registry = read => read == 1 ? Registered : Registered with { Revision = 11, Busy = true };
        var result = await fixture.Run();
        Assert.Equal(1, fixture.ProbeCalls);
        Assert.Equal(Disposition.Rejected, result.Disposition);
        Assert.Contains("writer-or-authority-changed", result.Blockers);
        Assert.False(result.MutationAuthorized);
    }

    [Fact]
    public async Task ALeaseOrUnreconciledEffectDefersWithinTheSameRetryBudget()
    {
        var fixture = new Fixture();
        fixture.Store.Registry = _ => Registered with { Busy = true };
        var first = await fixture.Run(operation: DiagnosisRunner.Admit);
        Assert.Equal(Disposition.Retry, first.Disposition);
        Assert.Equal(FailureClass.ProtectedOperation, first.Classification);
        Assert.Null(first.HostCommand);
        Assert.Equal(Disposition.Escalate, (await fixture.Run(3)).Disposition);
        Assert.Equal(0, fixture.ProbeCalls);
    }

    [Fact]
    public async Task PersistentUnknownUsesBoundedBackoffAndEndsInExplicitEscalation()
    {
        var fixture = new Fixture();
        Assert.Equal(30, (await fixture.Run(1)).RetryAfterSeconds);
        Assert.Equal(60, (await fixture.Run(2)).RetryAfterSeconds);
        var final = await fixture.Run(3);
        Assert.Equal(Disposition.Escalate, final.Disposition);
        Assert.Contains("diagnosis-retry-budget-exhausted", final.Blockers);
        Assert.Null(final.RetryAfterSeconds);
        Assert.Equal(Disposition.Rejected, (await fixture.Run(4)).Disposition);

        fixture.Now = Start.AddMinutes(3).AddSeconds(50);
        Assert.Equal(Disposition.Escalate, (await fixture.Run(1)).Disposition);
    }

    [Fact]
    public async Task ANewSuccessfulProbeCanResolveAnUnknownIncident()
    {
        var fixture = new Fixture { CurrentEvidence = NoSql with { Sql = Pass } };
        var result = await fixture.Run();
        Assert.Equal(Disposition.Resolved, result.Disposition);
        Assert.Equal(Strategy.NoAction, result.Strategy);
        Assert.Equal(Outcome.Passed, result.Evidence?.Probes.Sql.Outcome);
        Assert.False(result.MutationAuthorized);
    }

    [Fact]
    public async Task OnlyRecentSameAttemptHostObservationCanSupportARecommendation()
    {
        var fixture = new Fixture();
        var valid = CommandResponse();
        var recommendation = await fixture.Run(host: valid);
        Assert.Equal(Disposition.Recommended, recommendation.Disposition);
        Assert.Equal(Strategy.StartSqlOnExistingInstance, recommendation.Strategy);
        Assert.False(recommendation.MutationAuthorized);
        Assert.NotNull(recommendation.Evidence?.Host.CommandId);

        foreach (var property in new[] { "InstanceId", "DocumentVersion", "Comment", "ExecutionEndDateTime" })
        {
            var bad = CommandResponse();
            bad[property] = "foreign-or-stale";
            var result = await fixture.Run(host: bad);
            Assert.Equal(SqlServiceState.Unknown, result.Evidence?.Host.SqlService);
            Assert.Equal(Disposition.Retry, result.Disposition);
        }
        var old = CommandResponse();
        old["ExecutionStartDateTime"] = Start.AddMinutes(-2);
        old["ExecutionEndDateTime"] = Start.AddMinutes(-2);
        Assert.Equal(Disposition.Retry, (await fixture.Run(host: old)).Disposition);
        Assert.Equal(Disposition.Retry, (await fixture.Run(2, host: valid)).Disposition);
    }

    private static Incident IncidentFor() => new(Detector.IncidentSchema,
        Detector.IncidentId(Account, Region, "dev", Primary, Registered.Generation, Registered.AuthorityVersion, Start),
        Account, Region, "dev", Primary, Registered.Generation, Registered.AuthorityVersion,
        Start.AddMinutes(-2), Start.AddSeconds(1), Start, Start,
        IncidentKind.PersistentUnknown, "persistent-unknown", 3, NoSql);

    private static JsonObject CommandResponse()
    {
        var command = Host.Command(IncidentFor(), 1);
        return new()
        {
            ["CommandId"] = "8fc5dff4-a98c-4e32-9f1f-3264ef125314",
            ["InstanceId"] = command.InstanceId, ["DocumentName"] = command.DocumentName,
            ["DocumentVersion"] = command.DocumentVersion, ["Comment"] = command.Comment,
            ["Status"] = "Success", ["ResponseCode"] = 0,
            ["ExecutionStartDateTime"] = Start.AddSeconds(2), ["ExecutionEndDateTime"] = Start.AddSeconds(4),
            ["StandardOutputContent"] = JsonSerializer.Serialize(new
            {
                schema = "sql-host-observation.v2", sqlService = "stopped", backup = "idle", serviceJobIdle = true,
                storage = new { Primary.InstanceId, Primary.ProvisioningId, Primary.DataVolumeId }
            }, Json)
        };
    }

    private sealed class Fixture
    {
        public readonly FakeStore Store = new();
        public DateTimeOffset Now = Start.AddSeconds(10);
        public int ProbeCalls;
        public Evidence CurrentEvidence = NoSql;

        public Task<DiagnosisResult> Run(int attempt = 1, string operation = DiagnosisRunner.Assess, JsonObject? host = null)
        {
            var envelope = new JsonObject
            {
                ["source"] = Detector.IncidentSource, ["detail-type"] = Detector.IncidentType,
                ["account"] = Account, ["region"] = Region, ["time"] = Start,
                ["detail"] = JsonSerializer.SerializeToNode(IncidentFor(), Json)
            };
            var input = new JsonObject
            {
                ["event"] = envelope, ["operation"] = operation, ["attempt"] = attempt, ["hostInvocation"] = host?.DeepClone()
            };
            var runner = new DiagnosisRunner(Store,
                (_, _) =>
                {
                    ProbeCalls++;
                    return Task.FromResult(CurrentEvidence);
                },
                (_, _) => Task.FromResult(Healthy), Host, Account, Region, "dev", TimeSpan.FromMinutes(1), () => Now);
            return runner.Run(JsonSerializer.SerializeToElement(input), CancellationToken.None);
        }
    }

    private sealed class FakeStore : IDetectionStore
    {
        public int Reads;
        public Func<int, Registry?> Registry = _ => Registered;
        public Task<Registry?> GetWriter(DateTimeOffset now, CancellationToken cancellation) =>
            Task.FromResult(Registry(++Reads));
        public Task<DetectionState?> GetDetection(CancellationToken cancellation) => throw new NotSupportedException();
        public Task<bool> TrySave(Registry authority, long? expected, DetectionState state, CancellationToken cancellation) =>
            throw new NotSupportedException();
    }
}
