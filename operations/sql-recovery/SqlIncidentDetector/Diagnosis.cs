namespace SqlIncidentDetector;

public enum FailureClass
{
    Unknown, Contradictory, TransientResolved, SqlServiceStopped, GuestImpaired, Ec2SystemImpaired,
    InstanceStopped, InstanceStoppedByRequest, InstanceStoppedUnexpectedly, InstanceRetired, InstanceTerminating, InstanceTerminated, StorageImpaired, PossibleAvailabilityZoneImpact,
    Connectivity, SsmUnavailable, Credentials, Tls, KmsDependency, ProtectedOperation
}

public enum Strategy
{
    ReviewEvidence, NoAction, StartSqlOnExistingInstance, InvestigateGuest, RebootGuest, WaitForNativeEc2Recovery,
    ReviewExistingInstance, EvaluateReplacement, EvaluateRetiredWriter, InvestigateStorage, InvestigateAvailabilityZone,
    InvestigateConnectivity, InvestigateSsm, InvestigateCredentials, InvestigateTls, InvestigateKms, WaitForProtectedOperation
}

public enum Disposition { Rejected, CollectEvidence, Resolved, Recommended, Retry, Escalate }
public enum SqlServiceState { Unknown, Running, Stopped }
public enum BackupState { Unknown, Idle, Running, Inhibited, Uncertain }

public record ControlPlane(string? Lifecycle, DateTimeOffset? ObservedAt,
    Signal System, Signal Guest, Signal Storage, Signal Maintenance, Signal Zone)
{
    public bool AllowsServiceStart() => Lifecycle == "running" && System.Outcome == Outcome.Passed &&
        Guest.Outcome == Outcome.Passed && Storage.Outcome == Outcome.Passed && Maintenance.Outcome == Outcome.Passed;

    public bool AllowsGuestReboot() => Lifecycle == "running" && System.Outcome == Outcome.Passed &&
        Guest.Outcome == Outcome.Failed && Storage.Outcome == Outcome.Passed &&
        Maintenance.Outcome == Outcome.Passed && Zone.Outcome == Outcome.Passed;

    public static ControlPlane Unknown { get; } = new(null, null, Probe.Unknown("system-status-unavailable"),
        Probe.Unknown("guest-status-unavailable"), Probe.Unknown("storage-status-unavailable"),
        Probe.Unknown("maintenance-status-unavailable"), Probe.Unknown("zone-status-unavailable"));
}

public record HostObservation(SqlServiceState SqlService, BackupState Backup, DateTimeOffset? ObservedAt,
    string? CommandId, string? DocumentVersion, bool StorageVerified = false, bool ServiceJobIdle = false,
    string? BootId = null)
{
    public static HostObservation Unknown { get; } = new(SqlServiceState.Unknown, BackupState.Unknown, null, null, null);
}

public record DiagnosisEvidence(Evidence Probes, ControlPlane Ec2, Signal Ssm, HostObservation Host);
public record DiagnosisDecision(FailureClass Classification, Strategy Strategy, bool CanRetry, string[] Blockers);

public static class Diagnosis
{
    public static DiagnosisDecision Classify(DiagnosisEvidence evidence)
    {
        var (probe, ec2, ssm, host) = evidence;
        var sql = probe.Sql;
        var sqlWorks = sql.Outcome == Outcome.Passed;
        var lifecycle = probe.Ec2Instance.Code switch
        {
            "writer-ec2-stopped" or "writer-ec2-stopped-by-request" or "writer-ec2-stopped-unexpectedly" or
                "writer-ec2-retired" => "stopped",
            "writer-ec2-shutting-down" => "shutting-down",
            "writer-ec2-terminated" => "terminated",
            _ => null
        };
        var verified = sql.Code != "writer-identity-unverified";
        var guest = lifecycle is null ? probe.Ec2Instance : Probe.Unknown("instance-not-running");
        var ec2Failure = Failed(ec2.System) || Failed(ec2.Guest) || Failed(ec2.Storage) ||
            Failed(probe.Ec2System) || Failed(guest) || Failed(probe.Ec2Storage);
        var notRunning = lifecycle is not null || ec2.Lifecycle is "stopped" or "shutting-down" or "terminated";
        if ((lifecycle is not null && ec2.Lifecycle is not null && lifecycle != ec2.Lifecycle) ||
            (sqlWorks && (notRunning || ec2Failure || host.SqlService == SqlServiceState.Stopped ||
                Failed(probe.EcsDatabase))) ||
            (host.SqlService == SqlServiceState.Stopped && sql.Code == "tls-handshake-failed") ||
            (notRunning && host.SqlService == SqlServiceState.Running) ||
            Opposing(ec2.System, probe.Ec2System) || Opposing(ec2.Guest, guest) ||
            Opposing(ec2.Storage, probe.Ec2Storage))
            return Retry(FailureClass.Contradictory, Strategy.ReviewEvidence, "evidence-conflicts");

        if (Failed(ec2.Maintenance))
            return Retry(FailureClass.ProtectedOperation, Strategy.WaitForProtectedOperation, "ec2-maintenance-scheduled");
        if (host.Backup is BackupState.Running or BackupState.Inhibited or BackupState.Uncertain)
            return Retry(FailureClass.ProtectedOperation, Strategy.WaitForProtectedOperation,
                host.Backup switch
                {
                    BackupState.Running => "backup-active",
                    BackupState.Inhibited => "backup-inhibited",
                    _ => "backup-outcome-unreconciled"
                });

        if (lifecycle == "terminated")
            return ec2.Lifecycle == lifecycle
                ? Review(FailureClass.InstanceTerminated, Strategy.EvaluateReplacement,
                    "source-isolation-unverified", "recovery-point-unverified")
                : Retry(FailureClass.InstanceTerminated, Strategy.ReviewEvidence, "terminal-instance-state-unconfirmed");
        if (lifecycle == "stopped")
        {
            if (ec2.Lifecycle == "stopped" && ec2.Maintenance.Outcome == Outcome.Passed &&
                probe.Ec2Instance.Code == "writer-ec2-retired")
                return Review(FailureClass.InstanceRetired, Strategy.EvaluateRetiredWriter,
                    "source-retirement-and-recovery-point-revalidation-required");
            return Review(probe.Ec2Instance.Code switch
            {
                "writer-ec2-stopped-by-request" => FailureClass.InstanceStoppedByRequest,
                "writer-ec2-stopped-unexpectedly" => FailureClass.InstanceStoppedUnexpectedly,
                _ => FailureClass.InstanceStopped
            }, Strategy.ReviewExistingInstance, "operator-review-required-for-stopped-instance");
        }
        if (lifecycle == "shutting-down")
            return Retry(FailureClass.InstanceTerminating, Strategy.ReviewExistingInstance, "instance-transition-incomplete");

        if (!verified || notRunning)
            return Retry(FailureClass.Unknown, Strategy.ReviewEvidence, "writer-identity-or-lifecycle-unconfirmed");
        if (Failed(ec2.Storage) || Failed(probe.Ec2Storage))
            return Review(FailureClass.StorageImpaired, Strategy.InvestigateStorage, "storage-recovery-point-unverified");
        if (Failed(ec2.Zone) && (Failed(ec2.System) || Failed(ec2.Guest) ||
            Failed(probe.Ec2System) || Failed(guest)))
            return Review(FailureClass.PossibleAvailabilityZoneImpact, Strategy.InvestigateAvailabilityZone,
                "zone-impact-unconfirmed", "source-isolation-unverified");
        if (Failed(ec2.System) || Failed(probe.Ec2System))
            return Review(FailureClass.Ec2SystemImpaired, Strategy.WaitForNativeEc2Recovery, "native-recovery-status-unverified");
        if (Failed(ec2.Guest) || Failed(guest))
        {
            var reboot = ec2.AllowsGuestReboot() && Failed(guest) && host.BootId is not null &&
                host.SqlService == SqlServiceState.Stopped &&
                host.StorageVerified && host.ServiceJobIdle && host.Backup == BackupState.Idle && !Failed(ssm) &&
                sql.Code is "connection-refused" or "sql-timeout";
            return reboot ? Review(FailureClass.GuestImpaired, Strategy.RebootGuest, "fresh-reboot-preconditions-required") :
                Review(FailureClass.GuestImpaired, Strategy.InvestigateGuest, "guest-recovery-safety-unverified");
        }

        if (sql.Code == "tls-handshake-failed")
            return Review(FailureClass.Tls, Strategy.InvestigateTls, "tls-chain-or-identity-unverified");
        if (sql.Code is "probe-credentials-unavailable" or "sql-login-rejected")
            return Review(FailureClass.Credentials, Strategy.InvestigateCredentials, "probe-credentials-unverified");

        if (sqlWorks)
        {
            if (probe.EcsDatabase.Outcome == Outcome.Passed && Failed(probe.EcsKms))
                return Review(FailureClass.KmsDependency, Strategy.InvestigateKms, "application-kms-unhealthy");
            return new(FailureClass.TransientResolved, Strategy.NoAction, false, []);
        }

        var healthyHost = ec2.AllowsServiceStart();
        if (host.SqlService == SqlServiceState.Stopped)
        {
            if (Failed(ssm))
                return Retry(FailureClass.Contradictory, Strategy.ReviewEvidence, "ssm-connection-conflicts-with-host-observation");
            if (!healthyHost || host.Backup != BackupState.Idle || !host.StorageVerified || !host.ServiceJobIdle)
                return Retry(FailureClass.SqlServiceStopped, Strategy.ReviewEvidence, "host-health-or-maintenance-not-cleared");
            return Review(FailureClass.SqlServiceStopped, Strategy.StartSqlOnExistingInstance,
                "fresh-mutation-authority-and-operation-check-required");
        }
        if (Failed(ssm))
            return Retry(FailureClass.SsmUnavailable, Strategy.InvestigateSsm, "host-observation-unavailable");
        if (sql.Code == "sql-network-unreachable" ||
            (healthyHost && host.SqlService == SqlServiceState.Running &&
             sql.Code is "connection-refused" or "sql-timeout"))
            return Retry(FailureClass.Connectivity, Strategy.InvestigateConnectivity, "sql-path-unverified");

        return Retry(FailureClass.Unknown, Strategy.ReviewEvidence, "insufficient-current-evidence");
    }

    private static bool Failed(Signal signal) => signal.Outcome == Outcome.Failed;
    private static bool Opposing(Signal left, Signal right) =>
        left.Outcome != Outcome.Unknown && right.Outcome != Outcome.Unknown && left.Outcome != right.Outcome;
    private static DiagnosisDecision Retry(FailureClass failure, Strategy strategy, string reason) =>
        new(failure, strategy, true, [reason]);
    private static DiagnosisDecision Review(FailureClass failure, Strategy strategy, params string[] reasons) =>
        new(failure, strategy, false, reasons);
}
