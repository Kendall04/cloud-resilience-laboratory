using System.Text.Json;
using static SqlIncidentDetector.HostEvidence;

namespace SqlIncidentDetector;

public record DiagnosisResult(string Schema, string? IncidentId, Writer? Writer, long? WriterGeneration,
    long? AuthorityVersion, int Attempt, DateTimeOffset AssessedAt, FailureClass Classification,
    Strategy Strategy, Disposition Disposition, string[] Blockers, int? RetryAfterSeconds,
    DateTimeOffset? RetryUntil, HostCommand? HostCommand, DiagnosisEvidence? Evidence)
{
    public bool MutationAuthorized => false;
    // Run Command allows 30 seconds for delivery and the document allows 10 for execution.
    // Leave another five seconds for the workflow's dispatch call.
    public DateTime? HostDispatchBefore => HostCommand is null ? null : RetryUntil?.UtcDateTime.AddSeconds(-45);
}

public sealed class DiagnosisRunner(IDetectionStore store, Func<Writer, CancellationToken, Task<Evidence>> probe,
    Func<Writer, CancellationToken, Task<ControlPlane>> control, HostEvidence hostEvidence,
    string account, string region, string environment, TimeSpan interval, Func<DateTimeOffset> clock)
{
    private const string Schema = "sql-incident-diagnosis.v2";
    private const int MaxAttempts = 3;
    private static readonly TimeSpan HostObservationBudget = TimeSpan.FromSeconds(55);
    public const string Admit = "admitSqlIncident";
    public const string Assess = "diagnoseSqlIncident";

    public async Task<DiagnosisResult> Run(JsonElement input, CancellationToken cancellation)
    {
        var operation = String(input, "operation");
        var now = clock();
        if (operation is not (Admit or Assess) ||
            !input.TryGetProperty("attempt", out var attemptJson) || attemptJson.ValueKind != JsonValueKind.Number ||
            !attemptJson.TryGetInt32(out var attempt) || attempt is < 1 or > MaxAttempts ||
            !input.TryGetProperty("event", out var envelope) ||
            ReadIncident(envelope, now) is not { } incident)
            return Result(null, 0, now, FailureClass.Unknown, Strategy.ReviewEvidence, Disposition.Rejected,
                ["incident-envelope-invalid"]);

        var until = incident.LastObservedAt + Detector.IncidentLifetime(interval);
        if (now >= until)
            return Result(incident, attempt, now, FailureClass.Unknown, Strategy.ReviewEvidence,
                Disposition.Rejected, ["incident-expired"]);
        try
        {
            var authority = await store.GetWriter(now, cancellation);
            if (authority is null || authority.Writer != incident.Writer ||
                authority.Generation != incident.WriterGeneration || authority.AuthorityVersion != incident.AuthorityVersion)
                return Result(incident, attempt, clock(), FailureClass.Unknown, Strategy.ReviewEvidence,
                    Disposition.Rejected, ["writer-or-authority-stale"]);
            var admittedAt = clock();
            if (admittedAt >= until)
                return Result(incident, attempt, admittedAt, FailureClass.Unknown, Strategy.ReviewEvidence,
                    Disposition.Rejected, ["incident-expired"]);
            if (authority.Busy)
                return Finish(incident, attempt, until, admittedAt, new(FailureClass.ProtectedOperation,
                    Strategy.WaitForProtectedOperation, true, ["writer-operation-active-or-unreconciled"]));

            if (operation == Admit)
                return Result(incident, attempt, admittedAt, FailureClass.Unknown, Strategy.ReviewEvidence,
                    Disposition.CollectEvidence, [],
                    command: until - admittedAt >= HostObservationBudget ? hostEvidence.Command(incident, attempt) : null,
                    until: until);

            var observed = probe(authority.Writer, cancellation);
            var describe = control(authority.Writer, cancellation);
            await Task.WhenAll(observed, describe);

            var readAt = clock();
            var current = await store.GetWriter(readAt, cancellation);
            var assessedAt = clock();
            if (current != authority || assessedAt >= until)
                return Result(incident, attempt, assessedAt, FailureClass.Unknown, Strategy.ReviewEvidence,
                    Disposition.Rejected, [current != authority ? "writer-or-authority-changed" : "incident-expired"]);

            input.TryGetProperty("ssmConnection", out var ssm);
            input.TryGetProperty("hostInvocation", out var host);
            var evidence = new DiagnosisEvidence(await observed, await describe, ReadConnection(ssm, authority.Writer),
                hostEvidence.ReadCommand(host, incident, attempt, assessedAt));
            return Finish(incident, attempt, until, assessedAt, Diagnosis.Classify(evidence), evidence);
        }
        catch (Exception error) when (error is Amazon.Runtime.AmazonServiceException or HttpRequestException or
            OperationCanceledException or InvalidDataException or FormatException or KeyNotFoundException or JsonException)
        {
            return Finish(incident, attempt, until, clock(), new(FailureClass.Unknown,
                Strategy.ReviewEvidence, true, ["diagnosis-observation-incomplete"]));
        }
    }

    private Incident? ReadIncident(JsonElement envelope, DateTimeOffset now)
    {
        if (String(envelope, "source") != Detector.IncidentSource ||
            String(envelope, "detail-type") != Detector.IncidentType ||
            String(envelope, "account") != account || String(envelope, "region") != region ||
            !envelope.TryGetProperty("time", out var time) || time.ValueKind != JsonValueKind.String ||
            !time.TryGetDateTimeOffset(out var eventTime) ||
            !envelope.TryGetProperty("detail", out var detail) || detail.ValueKind != JsonValueKind.Object ||
            !detail.TryGetProperty("kind", out _) || !detail.TryGetProperty("authorityVersion", out _))
            return null;

        Incident? value;
        try
        {
            value = detail.Deserialize<Incident>(Wire.Json);
        }
        catch (JsonException)
        {
            return null;
        }

        if (value is null || value.Schema != Detector.IncidentSchema || value.Account != account ||
            value.Region != region || value.Environment != environment || value.Writer?.IsValid() != true ||
            value.Signals is null || string.IsNullOrEmpty(value.Trigger) ||
            value.WriterGeneration < 1 || value.AuthorityVersion < 0 || value.ConsecutiveObservations is < 2 or > 6 ||
            value.ScheduledAt == default || value.FirstObservedAt == default || value.DetectedAt == default ||
            value.ScheduledAt != Detector.Slot(value.ScheduledAt) || value.ScheduledAt > value.DetectedAt.AddSeconds(10) ||
            value.FirstObservedAt > value.LastObservedAt || value.DetectedAt > now.AddSeconds(10) ||
            value.LastObservedAt > now.AddSeconds(10) ||
            (eventTime - value.LastObservedAt).Duration() > TimeSpan.FromSeconds(1) ||
            (value.Kind == IncidentKind.PersistentUnknown &&
                (value.Trigger != "persistent-unknown" || value.ConsecutiveObservations < 3)) ||
            (value.Kind == IncidentKind.ConfirmedFailure && value.Trigger == "persistent-unknown") ||
            value.IncidentId != Detector.IncidentId(account, region, environment, value.Writer,
                value.WriterGeneration, value.AuthorityVersion, value.ScheduledAt))
            return null;
        return value;
    }

    private static DiagnosisResult Finish(Incident incident, int attempt, DateTimeOffset until,
        DateTimeOffset now, DiagnosisDecision decision, DiagnosisEvidence? evidence = null)
    {
        var delay = attempt == 1 ? 30 : 60;
        var disposition = decision.Classification == FailureClass.TransientResolved ? Disposition.Resolved :
            decision.Strategy is Strategy.StartSqlOnExistingInstance or Strategy.RebootGuest or Strategy.WaitForNativeEc2Recovery
                ? Disposition.Recommended :
            decision.CanRetry && attempt < MaxAttempts && now.AddSeconds(delay) < until ? Disposition.Retry :
            Disposition.Escalate;
        var blockers = decision.CanRetry && disposition == Disposition.Escalate
            ? decision.Blockers.Append("diagnosis-retry-budget-exhausted").ToArray() : decision.Blockers;
        return Result(incident, attempt, now, decision.Classification, decision.Strategy, disposition, blockers,
            evidence, retry: disposition == Disposition.Retry ? delay : null, until: until);
    }

    private static DiagnosisResult Result(Incident? incident, int attempt, DateTimeOffset now,
        FailureClass classification, Strategy strategy, Disposition disposition, string[] blockers,
        DiagnosisEvidence? evidence = null, HostCommand? command = null, int? retry = null, DateTimeOffset? until = null) =>
        new(Schema, incident?.IncidentId, incident?.Writer, incident?.WriterGeneration, incident?.AuthorityVersion,
            attempt, now, classification, strategy, disposition, blockers, retry, until, command, evidence);
}
