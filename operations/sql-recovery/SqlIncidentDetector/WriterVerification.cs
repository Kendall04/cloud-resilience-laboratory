using System.Text.Json;

namespace SqlIncidentDetector;

public record VerificationResult(bool InfrastructureReady, Signal Sql, ControlPlane? Ec2 = null,
    bool IdentityVerified = false, bool DataVolumeVerified = false, bool NativeRecoveryConfigured = false);

public sealed class WriterVerification(IDetectionStore store, Func<Writer, bool, CancellationToken, Task<WriterApplication>> sql,
    Func<Writer, CancellationToken, Task<bool>> volume, Func<Writer, CancellationToken, Task<ControlPlane>> control,
    Func<DateTimeOffset> clock)
{
    public const string Operation = "verifySqlWriter";
    private static VerificationResult Unconfirmed { get; } = new(false, Probe.Unknown("writer-scope-unconfirmed"));

    public async Task<VerificationResult> Run(JsonElement input, CancellationToken cancellation)
    {
        if (!input.TryGetProperty("writer", out var target) || target.ValueKind != JsonValueKind.Object ||
            target.Deserialize<Writer>(Wire.Json) is not { } writer || !writer.IsValid() ||
            !ReadNumber(input, "writerGeneration", out var generation) ||
            !ReadNumber(input, "authorityVersion", out var version))
            return Unconfirmed;

        var requiresLease = !input.TryGetProperty("observeWithoutAuthority", out var observe) ||
            observe.ValueKind != JsonValueKind.True;
        var authority = await store.GetWriter(clock(), cancellation);
        if (authority is null || authority.Busy != requiresLease || authority.Writer != writer || authority.Generation != generation ||
            authority.AuthorityVersion != version)
            return Unconfirmed;

        var controlOnly = input.TryGetProperty("controlOnly", out var skipSql) && skipSql.ValueKind == JsonValueKind.True;
        var checkSql = sql(writer, controlOnly, cancellation);
        var checkVolume = volume(writer, cancellation);
        var checkHost = control(writer, cancellation);
        await Task.WhenAll(checkSql, checkVolume, checkHost);

        if (await store.GetWriter(clock(), cancellation) != authority)
            return Unconfirmed;
        var application = await checkSql;
        var host = await checkHost;
        var data = await checkVolume;
        return new(application.IdentityVerified && data && host.AllowsServiceStart(), application.Sql, host,
            application.IdentityVerified, data, application.NativeRecoveryConfigured);
    }

    private static bool ReadNumber(JsonElement input, string name, out long number)
    {
        number = 0;
        return input.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number &&
            value.TryGetInt64(out number);
    }
}
