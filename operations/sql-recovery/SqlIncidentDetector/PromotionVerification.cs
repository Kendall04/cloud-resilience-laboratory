using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SqlIncidentDetector;

public sealed class PromotionVerification(IDetectionStore store,
    Func<Writer, CancellationToken, Task<WriterApplication>> verifySql,
    Func<Writer, CancellationToken, Task<bool>> verifyDataVolume,
    HttpClient http)
{
    public const string Operation = "verifySqlPromotion";
    private const int Port = 8081;

    public async Task<object> Run(JsonElement input, CancellationToken ct)
    {
        var request = input.Deserialize<Request>(Wire.Json);
        if (request is null || request.Writer?.IsValid() != true || request.Generation < 2 || request.AuthorityVersion < 1 ||
            !PrivateAddress(request.Address) || !Regex.IsMatch(request.Nonce, "^[a-f0-9]{64}$") ||
            request.Tasks is not { Length: >= 1 and <= 16 } ||
            request.Tasks.Any(task => !PrivateAddress(task.Address) || task.Address == request.Address ||
                !Regex.IsMatch(task.Arn, @"^arn:aws:ecs:[a-z0-9-]+:[0-9]{12}:task/[A-Za-z0-9_-]+/[a-f0-9]{32}$")) ||
            request.Tasks.Select(task => task.Address).Distinct().Count() != request.Tasks.Length ||
            request.Tasks.Select(task => task.Arn).Distinct().Count() != request.Tasks.Length)
            return Unverified("promotion-input-unverified");

        var before = await store.GetWriter(DateTimeOffset.UtcNow, ct);
        if (before is not { Busy: true } || (before.Writer, before.Generation, before.AuthorityVersion) !=
            (request.Writer, request.Generation, request.AuthorityVersion))
            return Unverified("promotion-authority-changed");

        var sql = await verifySql(before.Writer, ct);
        if (!sql.IdentityVerified || sql.Sql.Outcome != Outcome.Passed)
            return Unverified(sql.Sql.Code);
        if (!await verifyDataVolume(before.Writer, ct))
            return Unverified("promotion-data-unverified");

        var verified = await Task.WhenAll(request.Tasks.Select((task, ordinal) => VerifyTask(request, task, ordinal == 0, ct)));
        if (verified.Any(value => value is null))
            return Unverified("ecs-sql-or-kms-unverified");
        var after = await store.GetWriter(DateTimeOffset.UtcNow, ct);
        if (after != before)
            return Unverified("promotion-authority-changed");
        return new { status = "verified", request.Nonce, taskCount = request.Tasks.Length,
            syntheticRolledBack = verified[0]!.WriteRolledBack, recoveredDataDecrypted = verified.Any(task => task!.RecoveredRow) };
    }

    private async Task<TaskReadback?> VerifyTask(Request request, RuntimeTask task, bool write, CancellationToken ct)
    {
        var endpoint = new UriBuilder(Uri.UriSchemeHttp, task.Address, Port, "/internal/sql-recovery/verify").Uri;
        try
        {
            using var response = await http.PostAsJsonAsync(endpoint, new { request.Address, request.Nonce, Write = write }, ct);
            if (response.StatusCode != HttpStatusCode.OK)
                return null;
            var result = await response.Content.ReadFromJsonAsync<TaskReadback>(cancellationToken: ct);
            return result is { Status: "verified" } &&
                (result.Nonce, result.WriterAddress, result.TaskAddress, result.WriteRolledBack) ==
                (request.Nonce, request.Address, task.Address, write) ? result : null;
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException or JsonException)
        {
            return null;
        }
    }

    private static object Unverified(string code) => new { status = "unverified", code };

    private static bool PrivateAddress(string value)
    {
        if (!IPAddress.TryParse(value, out var address) || address.AddressFamily != AddressFamily.InterNetwork ||
            address.ToString() != value)
            return false;
        var bytes = address.GetAddressBytes();
        return bytes[0] == 10 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 || bytes[0] == 192 && bytes[1] == 168;
    }

    private sealed record Request(Writer Writer, long Generation, long AuthorityVersion, string Address, string Nonce, RuntimeTask[] Tasks);
    private sealed record RuntimeTask(string Arn, string Address);
    private sealed record TaskReadback(string Status, string Nonce, string WriterAddress, string TaskAddress,
        bool RecoveredRow, bool WriteRolledBack);
}
