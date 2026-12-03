namespace SqlIncidentDetector;

public interface IDetectionStore
{
    Task<Registry?> GetWriter(DateTimeOffset now, CancellationToken cancellation);
    Task<DetectionState?> GetDetection(CancellationToken cancellation);
    Task<bool> TrySave(Registry authority, long? expected, DetectionState state, CancellationToken cancellation);
}

public record CheckResult(string Status, Evidence? Signals = null, string? IncidentId = null);

public sealed class CheckRunner(IDetectionStore store, Detector detector,
    Func<Writer, CancellationToken, Task<Evidence>> observe,
    Func<Incident, CancellationToken, Task<bool>> publish, Func<DateTimeOffset> clock,
    TimeSpan interval)
{
    public async Task<CheckResult> Check(DateTimeOffset time, CancellationToken cancellation)
    {
        var now = clock();
        if (time > now.AddSeconds(10) || now - time > TimeSpan.FromSeconds(75))
            return new("schedule-out-of-window");
        var slot = Detector.Slot(time);
        var writer = await store.GetWriter(now, cancellation);
        if (writer is null)
            return new("writer-not-registered");
        if (writer.Busy)
            return new("writer-recovery-in-progress");

        var previous = await store.GetDetection(cancellation);
        if (previous is not null && previous.Slot > slot)
            return new("older-schedule-slot");
        DetectionState next;
        Evidence? evidence = null;
        if (previous is not null && previous.Slot == slot)
        {
            if (!Detector.SameWriter(writer, previous) || previous.Published || previous.Incident is null)
                return new("duplicate-schedule-slot");
            next = previous;
        }
        else
        {
            evidence = await observe(writer.Writer, cancellation);
            next = detector.Advance(writer, previous, slot, clock(), evidence);
            if (!await store.TrySave(writer, previous?.Revision, next, cancellation))
                return new("writer-or-slot-changed", evidence);
        }

        if (next.Incident is not { } incident || next.Published || next.Outcome == Outcome.Passed ||
            next.Count < incident.ConsecutiveObservations || next.Failure != incident.Trigger)
            return new(next.Outcome.ToString().ToLowerInvariant(), evidence, next.Incident?.IncidentId);
        if (clock() - incident.LastObservedAt > Detector.IncidentLifetime(interval))
            return new("incident-publication-expired", evidence, incident.IncidentId);

        // The event receiver must recheck generation and authority version as well.
        var current = await store.GetWriter(clock(), cancellation);
        if (current is null || current != writer || current.Busy)
            return new("writer-or-slot-changed", evidence, incident.IncidentId);
        if (!await publish(incident, cancellation))
            return new("incident-publication-unconfirmed", evidence, incident.IncidentId);

        var acknowledged = next with { Revision = next.Revision + 1, Published = true };
        var saved = await store.TrySave(writer, next.Revision, acknowledged, cancellation);
        return new(saved ? "incident-published" : "incident-acknowledgement-unconfirmed",
            evidence, incident.IncidentId);
    }
}
