using System.Diagnostics;

namespace SqlBackup;

// Monotonic elapsed milliseconds of the stages of one CLI action. A repeated stage accumulates.
public sealed class StageTimings
{
    private readonly Dictionary<string, long> elapsed = new(StringComparer.Ordinal);

    public IReadOnlyDictionary<string, long> Milliseconds => elapsed;

    public void Add(string name, Stopwatch watch) => elapsed[name] = elapsed.GetValueOrDefault(name) + watch.ElapsedMilliseconds;

    public static IReadOnlyDictionary<string, long> Merge(params StageTimings[] parts) =>
        parts.SelectMany(part => part.elapsed).ToDictionary(item => item.Key, item => item.Value, StringComparer.Ordinal);
}
