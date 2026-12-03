using System.Globalization;
using System.Text.Json;

namespace SqlIncidentDetector;

public record HostCommand(string DocumentName, string DocumentVersion, string InstanceId, string Comment);

public sealed class HostEvidence(string documentName, string documentVersion)
{
    public HostCommand Command(Incident incident, int attempt) =>
        new(documentName, documentVersion, incident.Writer.InstanceId,
            FormattableString.Invariant($"sql-diagnosis:{incident.IncidentId}:{attempt}"));

    public HostObservation ReadCommand(JsonElement response, Incident incident, int attempt, DateTimeOffset now)
    {
        var expected = Command(incident, attempt);
        var commandId = String(response, "CommandId");
        if (!Guid.TryParseExact(commandId, "D", out _) ||
            String(response, "InstanceId") != expected.InstanceId ||
            String(response, "DocumentName") != expected.DocumentName ||
            String(response, "DocumentVersion") != expected.DocumentVersion ||
            String(response, "Comment") != expected.Comment ||
            String(response, "Status") != "Success" ||
            !response.TryGetProperty("ResponseCode", out var code) || code.ValueKind != JsonValueKind.Number ||
            !code.TryGetInt32(out var exitCode) || exitCode != 0 ||
            !Time(response, "ExecutionStartDateTime", out var start) ||
            !Time(response, "ExecutionEndDateTime", out var end) ||
            start < incident.LastObservedAt.AddSeconds(-1) || end < start ||
            end > now.AddSeconds(5) || now - end > TimeSpan.FromSeconds(90) ||
            String(response, "StandardOutputContent") is not { Length: > 0 and <= 2048 } output)
            return HostObservation.Unknown;

        try
        {
            using var document = JsonDocument.Parse(output);
            var data = document.RootElement;
            if (String(data, "schema") != "sql-host-observation.v2")
                return HostObservation.Unknown;
            var service = String(data, "sqlService") switch
            {
                "running" => SqlServiceState.Running,
                "stopped" => SqlServiceState.Stopped,
                _ => SqlServiceState.Unknown
            };
            var backup = String(data, "backup") switch
            {
                "idle" => BackupState.Idle,
                "running" => BackupState.Running,
                "inhibited" => BackupState.Inhibited,
                "uncertain" => BackupState.Uncertain,
                _ => BackupState.Unknown
            };
            var storageVerified = data.TryGetProperty("storage", out var storage) &&
                String(storage, "provisioningId") == incident.Writer.ProvisioningId &&
                String(storage, "instanceId") == incident.Writer.InstanceId &&
                String(storage, "dataVolumeId") == incident.Writer.DataVolumeId;
            var jobIdle = data.TryGetProperty("serviceJobIdle", out var idle) && idle.ValueKind == JsonValueKind.True;
            var bootId = String(data, "bootId");
            return new(service, backup, end, commandId, expected.DocumentVersion, storageVerified, jobIdle,
                Guid.TryParseExact(bootId, "D", out _) ? bootId : null);
        }
        catch (JsonException)
        {
            return HostObservation.Unknown;
        }
    }

    public static Signal ReadConnection(JsonElement response, Writer writer)
    {
        if (String(response, "Target") != writer.InstanceId)
            return Probe.Unknown("ssm-connection-unconfirmed");
        return String(response, "Status") switch
        {
            "connected" => new(Outcome.Passed, "ssm-connected"),
            "notconnected" => new(Outcome.Failed, "ssm-not-connected"),
            _ => Probe.Unknown("ssm-connection-unconfirmed")
        };
    }

    internal static string? String(JsonElement element, string key) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(key, out var value) &&
        value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool Time(JsonElement response, string key, out DateTimeOffset time) =>
        DateTimeOffset.TryParse(String(response, key), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out time);
}
