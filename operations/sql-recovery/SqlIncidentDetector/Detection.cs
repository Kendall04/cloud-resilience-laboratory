using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SqlIncidentDetector;

public enum Outcome { Passed, Failed, Unknown }
public enum IncidentKind { ConfirmedFailure, PersistentUnknown }
public record Writer(string InstanceId, string AvailabilityZone, string ProvisioningId, string RootVolumeId,
    string DataVolumeId)
{
    public bool IsValid() =>
        Matches(InstanceId, "i-[a-f0-9]{17}") && Matches(AvailabilityZone, "[a-z]{2}(?:-[a-z0-9]+)+-[0-9][a-z]") &&
        Matches(ProvisioningId, "[A-Za-z0-9._-]{1,128}") && RootVolumeId != DataVolumeId &&
        Matches(RootVolumeId, "vol-[a-f0-9]{17}") && Matches(DataVolumeId, "vol-[a-f0-9]{17}");

    private static bool Matches(string? value, string pattern) =>
        value is not null && Regex.IsMatch(value, "\\A" + pattern + "\\z", RegexOptions.CultureInvariant);
}
public record Registry(long Revision, Writer Writer, long Generation, long AuthorityVersion, bool Busy);
public record Signal(Outcome Outcome, string Code, DateTimeOffset? ObservedAt = null);
public record Evidence(Signal Sql, Signal Ec2System, Signal Ec2Instance, Signal Ec2Storage,
    Signal EcsDatabase, Signal EcsKms);
public record Incident(string Schema, string IncidentId, string Account, string Region,
    string Environment, Writer Writer, long WriterGeneration, long AuthorityVersion,
    DateTimeOffset FirstObservedAt, DateTimeOffset DetectedAt, DateTimeOffset LastObservedAt, DateTimeOffset ScheduledAt,
    IncidentKind Kind, string Trigger, int ConsecutiveObservations, Evidence Signals);
public record DetectionState(long Revision, Writer Writer, long Generation, long AuthorityVersion,
    DateTimeOffset Slot, Outcome Outcome, string? Failure, int Count,
    DateTimeOffset? FirstFailure, DateTimeOffset? LastFailure, Incident? Incident, bool Published);

internal static class Wire
{
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false) }
    };
}

public sealed class Detector(string account, string region, string environment, TimeSpan interval, int threshold)
{
    public const string IncidentSchema = "sql-writer-incident.v2";
    public const string IncidentSource = "demo.sql-recovery";
    public const string IncidentType = "SQL Writer Incident";

    public static TimeSpan IncidentLifetime(TimeSpan interval) => interval + TimeSpan.FromMinutes(3);

    public static string IncidentId(string account, string region, string environment, Writer writer,
        long generation, long authorityVersion, DateTimeOffset slot)
    {
        var identity = FormattableString.Invariant(
            $"{account}/{region}/{environment}/{writer.InstanceId}/{writer.AvailabilityZone}/{writer.ProvisioningId}/{writer.RootVolumeId}/{writer.DataVolumeId}/{generation}/{authorityVersion}/{slot.ToUnixTimeSeconds()}");
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(identity)));
    }

    public static DateTimeOffset Slot(DateTimeOffset time) =>
        DateTimeOffset.FromUnixTimeSeconds(time.ToUnixTimeSeconds() / 60 * 60);

    public static bool SameWriter(Registry registry, DetectionState state) =>
        state.Writer == registry.Writer && state.Generation == registry.Generation &&
        state.AuthorityVersion == registry.AuthorityVersion;

    public DetectionState Advance(Registry registry, DetectionState? previous,
        DateTimeOffset slot, DateTimeOffset now, Evidence evidence)
    {
        if (registry.Busy || (previous is not null && previous.Slot >= slot))
            throw new InvalidOperationException("Detection slot was not admitted");

        var prior = previous is not null && SameWriter(registry, previous) ? previous : null;
        var ec2 = new[] { ("ec2-system", evidence.Ec2System),
            ("ec2-instance", evidence.Ec2Instance), ("ec2-storage", evidence.Ec2Storage) }
            .FirstOrDefault(item => item.Item2.Outcome == Outcome.Failed && item.Item2.ObservedAt.HasValue);

        // An observed SQL response contradicts an infrastructure-only outage.
        var (outcome, failure, observed) = evidence.Sql.Outcome switch
        {
            Outcome.Passed when ec2.Item2 is null => (Outcome.Passed, null, null),
            Outcome.Failed when evidence.Sql.ObservedAt.HasValue =>
                (Outcome.Failed, "sql:" + evidence.Sql.Code, evidence.Sql.ObservedAt),
            Outcome.Unknown when ec2.Item2 is not null =>
                (Outcome.Failed, ec2.Item1, ec2.Item2.ObservedAt),
            _ => (Outcome.Unknown, "persistent-unknown", now)
        };
        var required = outcome == Outcome.Unknown ? Math.Max(3, threshold) : threshold;
        var kind = outcome == Outcome.Unknown ? IncidentKind.PersistentUnknown : IncidentKind.ConfirmedFailure;
        var continuous = failure is not null && prior is not null && prior.Failure == failure &&
            prior.Slot + interval == slot;
        var count = outcome == Outcome.Passed ? 0 : !continuous ? 1 :
            observed > prior!.LastFailure ? Math.Min(required, prior.Count + 1) : prior!.Count;
        var first = outcome == Outcome.Passed ? null : continuous ? prior!.FirstFailure : observed;
        var last = continuous && prior!.LastFailure > observed ? prior.LastFailure : observed;

        var incident = outcome == Outcome.Passed ? null : prior?.Incident;
        var published = incident is not null && prior!.Published;
        if (count >= required && incident is null && first.HasValue)
        {
            var id = IncidentId(account, region, environment, registry.Writer,
                registry.Generation, registry.AuthorityVersion, slot);
            incident = new(IncidentSchema, id, account, region, environment,
                registry.Writer, registry.Generation, registry.AuthorityVersion,
                first.Value, now, last!.Value, slot, kind, failure!, count, evidence);
        }
        else if (incident is not null && !published && count >= required && last > incident.LastObservedAt)
        {
            incident = incident with { FirstObservedAt = first!.Value, LastObservedAt = last!.Value,
                Kind = kind, Trigger = failure!, ConsecutiveObservations = count, Signals = evidence };
        }

        return new((previous?.Revision ?? 0) + 1, registry.Writer, registry.Generation,
            registry.AuthorityVersion, slot, outcome, failure, count, first, last, incident, published);
    }
}
