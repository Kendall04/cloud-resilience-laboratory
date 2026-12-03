using System.Data;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Amazon.CloudWatch;
using Amazon.CloudWatch.Model;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using Microsoft.Data.SqlClient;
using DescribeInstancesRequest = Amazon.EC2.Model.DescribeInstancesRequest;
using DescribeVolumesRequest = Amazon.EC2.Model.DescribeVolumesRequest;
using IAmazonEC2 = Amazon.EC2.IAmazonEC2;
using Instance = Amazon.EC2.Model.Instance;

namespace SqlIncidentDetector;

public record WriterApplication(Signal Sql, bool IdentityVerified, bool NativeRecoveryConfigured);

public sealed class Probe(IAmazonEC2 ec2, IAmazonCloudWatch cloudWatch, IAmazonSecretsManager secrets,
    HttpClient http, string vpc, string secretArn, string secretVersion, string serverName,
    string database, Uri? readiness)
{
    private static readonly string[] MetricNames =
        ["StatusCheckFailed_System", "StatusCheckFailed_Instance", "StatusCheckFailed_AttachedEBS"];
    public const string User = "sql_health_probe";
    public static Signal Unknown(string code) => new(Outcome.Unknown, code);
    private static readonly Signal Missing = Unknown("metric-missing");

    public async Task<Evidence> Observe(Writer writer, CancellationToken cancellation)
    {
        var ecs = Readiness(cancellation);
        var (address, stopped) = await Resolve(writer, cancellation);
        if (address is null)
        {
            var optional = await ecs;
            var unverified = Unknown("writer-identity-unverified");
            if (stopped is not null)
            {
                var skipped = Unknown("writer-ec2-not-running");
                return new(skipped, skipped, stopped, skipped, optional.Database, optional.Kms);
            }
            return new(unverified, unverified, unverified, unverified, optional.Database, optional.Kms);
        }
        var sql = Sql(address, cancellation);
        var status = Metrics(writer, cancellation);
        await Task.WhenAll(sql, status, ecs);
        var (db, kms) = await ecs;
        var checks = await status;
        return new(await sql, checks[0], checks[1], checks[2], db, kms);
    }

    private async Task<(IPAddress? Address, Signal? Stopped)> Resolve(Writer writer, CancellationToken cancellation)
        => InterpretDescription(await Describe(writer, cancellation), writer, vpc, DateTimeOffset.UtcNow);

    private async Task<Instance?> Describe(Writer writer, CancellationToken cancellation)
    {
        try
        {
            using var budget = Budget(cancellation, 4);
            var response = await ec2.DescribeInstancesAsync(new DescribeInstancesRequest
            {
                InstanceIds = [writer.InstanceId]
            }, budget.Token);
            return response.Reservations?.SelectMany(r => r.Instances ?? []).SingleOrDefault();
        }
        catch (Exception error) when (error is Amazon.Runtime.AmazonServiceException or
            OperationCanceledException or HttpRequestException or InvalidOperationException)
        {
            return null;
        }
    }

    public static (IPAddress? Address, Signal? Stopped) InterpretDescription(Instance? observed, Writer writer,
        string vpc, DateTimeOffset at)
    {
        // EC2 omits the VPC of an instance that is shutting down or terminated; its other identity fields remain.
        var vpcGone = observed?.State?.Name?.Value is "shutting-down" or "terminated" && string.IsNullOrEmpty(observed.VpcId);
        if (observed is null || observed.InstanceId != writer.InstanceId || (observed.VpcId != vpc && !vpcGone) ||
            observed.Placement?.AvailabilityZone != writer.AvailabilityZone ||
            observed.Tags?.Any(tag => tag.Key == "Environment" && tag.Value == "dev") != true ||
            observed.Tags?.Any(tag => tag.Key == "Project" && tag.Value == "demo") != true ||
            observed.Tags?.Any(tag => tag.Key == "Role" && tag.Value == "sql") != true ||
            observed.Tags?.Any(tag => tag.Key == "SqlProvisioningId" && tag.Value == writer.ProvisioningId) != true)
            return (null, null);
        var state = observed.State?.Name?.Value;
        if (state == "stopped")
        {
            var code = observed.StateReason?.Code switch
            {
                "Client.UserInitiatedShutdown" => "writer-ec2-stopped-by-request",
                "Server.ScheduledStop" => "writer-ec2-retired",
                "Server.InternalError" or "Server.SpotInstanceShutdown" => "writer-ec2-stopped-unexpectedly",
                _ => "writer-ec2-stopped"
            };
            return (null, new(Outcome.Failed, code, at));
        }
        if (state is "shutting-down" or "terminated")
            return (null, new(Outcome.Failed, "writer-ec2-" + state, at));

        var root = observed.BlockDeviceMappings?.SingleOrDefault(x => x.DeviceName == observed.RootDeviceName);
        var data = observed.BlockDeviceMappings?.SingleOrDefault(x => x.Ebs?.VolumeId == writer.DataVolumeId);
        if (state != "running" || root?.Ebs?.VolumeId != writer.RootVolumeId || data?.Ebs?.Status?.Value != "attached" ||
            data?.Ebs?.DeleteOnTermination != false)
            return (null, null);
        return IPAddress.TryParse(observed.PrivateIpAddress, out var address) &&
            address.AddressFamily == AddressFamily.InterNetwork ? (address, null) : (null, null);
    }

    public async Task<WriterApplication> VerifyApplication(Writer writer, bool controlOnly, CancellationToken cancellation)
    {
        var instance = await Describe(writer, cancellation);
        var (address, _) = InterpretDescription(instance, writer, vpc, DateTimeOffset.UtcNow);
        if (address is null)
            return new(Unknown("writer-identity-unverified"), false, false);
        // The DEV launch recipe uses a supported, EBS-only t3a.small with default tenancy.
        var nativeRecovery = instance?.InstanceType?.Value == "t3a.small" &&
            instance.RootDeviceType?.Value == "ebs" && instance.Placement?.Tenancy?.Value == "default" &&
            instance.MaintenanceOptions?.AutoRecovery?.Value == "default";
        return new(controlOnly ? Unknown("sql-observation-not-requested") :
            await Sql(address, cancellation, checkLayout: true), true, nativeRecovery);
    }

    public async Task<bool> VerifyDataVolume(Writer writer, CancellationToken cancellation)
    {
        try
        {
            using var budget = Budget(cancellation, 4);
            var response = await ec2.DescribeVolumesAsync(new DescribeVolumesRequest
            {
                VolumeIds = [writer.DataVolumeId]
            }, budget.Token);
            var volume = response.Volumes?.SingleOrDefault();
            var attachment = volume?.Attachments?.SingleOrDefault();
            return volume?.VolumeId == writer.DataVolumeId && volume.AvailabilityZone == writer.AvailabilityZone &&
                volume.Encrypted == true && volume.VolumeType?.Value == "gp3" && volume.State?.Value == "in-use" &&
                attachment?.InstanceId == writer.InstanceId && attachment.State?.Value == "attached" &&
                attachment.DeleteOnTermination == false;
        }
        catch (Exception error) when (error is Amazon.Runtime.AmazonServiceException or
            OperationCanceledException or HttpRequestException or InvalidOperationException)
        {
            return false;
        }
    }

    private async Task<Signal[]> Metrics(Writer writer, CancellationToken cancellation)
    {
        var end = Detector.Slot(DateTimeOffset.UtcNow);
        var start = end.AddMinutes(-3);
        try
        {
            using var budget = Budget(cancellation, 4);
            var response = await cloudWatch.GetMetricDataAsync(new GetMetricDataRequest
            {
                StartTime = start.UtcDateTime,
                EndTime = end.UtcDateTime,
                MetricDataQueries = MetricNames.Select((name, i) => new MetricDataQuery
                {
                    Id = $"check{i}", ReturnData = true,
                    MetricStat = new MetricStat
                    {
                        Period = 60, Stat = "Maximum",
                        Metric = new Metric
                        {
                            Namespace = "AWS/EC2", MetricName = name,
                            Dimensions = [new() { Name = "InstanceId", Value = writer.InstanceId }]
                        }
                    }
                }).ToList()
            }, budget.Token);
            return MetricNames.Select((_, i) => InterpretMetric(
                response.MetricDataResults?.SingleOrDefault(x => x.Id == $"check{i}"), start, end)).ToArray();
        }
        catch (Exception error) when (error is Amazon.Runtime.AmazonServiceException or
            OperationCanceledException or HttpRequestException or InvalidOperationException)
        {
            var unavailable = Unknown("metric-query-unavailable");
            return [unavailable, unavailable, unavailable];
        }
    }

    public static Signal InterpretMetric(MetricDataResult? result, DateTimeOffset start, DateTimeOffset end)
    {
        if (result?.StatusCode != StatusCode.Complete || result.Timestamps is not { Count: > 0 } times ||
            result.Values is not { } values || times.Count != values.Count)
            return Missing;
        var index = Enumerable.Range(0, times.Count).OrderByDescending(i => times[i]).First();
        var at = new DateTimeOffset(DateTime.SpecifyKind(times[index], DateTimeKind.Utc));
        if (at < start || at >= end || times.Count(time => time == times[index]) != 1)
            return Missing;
        return values[index] switch
        {
            0 => new(Outcome.Passed, "status-check-passed", at),
            1 => new(Outcome.Failed, "status-check-failed", at),
            _ => Unknown("metric-value-invalid")
        };
    }

    private async Task<Signal> Sql(IPAddress address, CancellationToken cancellation, bool checkLayout = false)
    {
        string password;
        try
        {
            using var budget = Budget(cancellation, 4);
            var secret = await secrets.GetSecretValueAsync(new GetSecretValueRequest
            {
                SecretId = secretArn, VersionId = secretVersion
            }, budget.Token);
            if (secret.ARN != secretArn || secret.VersionId != secretVersion || secret.SecretString is null)
                return Unknown("probe-credentials-unavailable");
            using var payload = JsonDocument.Parse(secret.SecretString);
            var root = payload.RootElement;
            if (root.GetProperty("username").GetString() != User ||
                root.GetProperty("password").GetString() is not { Length: > 0 } approved)
                return Unknown("probe-credentials-unavailable");
            password = approved;
        }
        catch (Exception error) when (error is Amazon.Runtime.AmazonServiceException or OperationCanceledException or
            HttpRequestException or JsonException or InvalidOperationException or KeyNotFoundException)
        {
            return Unknown("probe-credentials-unavailable");
        }

        try
        {
            using var budget = Budget(cancellation, 6);
            await using var connection = new SqlConnection(ConnectionSettings(address, serverName, database, password));
            await connection.OpenAsync(budget.Token);
            await using var command = connection.CreateCommand();
            command.CommandType = CommandType.Text;
            command.CommandText = checkLayout ? ApplicationVolumeQuery : "SELECT CAST(1 AS int);";
            command.CommandTimeout = 2;
            var result = await command.ExecuteScalarAsync(budget.Token);
            var at = DateTimeOffset.UtcNow;
            return result is int number && number == 1 ? new(Outcome.Passed, "sql-query-passed", at) :
                new(Outcome.Failed, checkLayout ? "sql-layout-unverified" : "sql-response-invalid", at);
        }
        catch (Exception error) when (error is SqlException or OperationCanceledException or
            SocketException or AuthenticationException or InvalidOperationException)
        {
            return await ClassifySqlFailure(error, address, 1433, cancellation);
        }
    }

    // Check the application catalog without returning file names or using a privileged login.
    private const string ApplicationVolumeQuery = """
        DECLARE @directory nvarchar(260) = N'/var/opt/mssql/app-data/database/';
        SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.database_files WHERE type = 0)
                     AND EXISTS (SELECT 1 FROM sys.database_files WHERE type = 1)
                     AND NOT EXISTS (
                         SELECT 1 FROM sys.database_files
                         WHERE type NOT IN (0, 1) OR state <> 0 OR physical_name IS NULL
                            OR LEFT(physical_name, LEN(@directory)) COLLATE Latin1_General_100_BIN2 <> @directory
                            OR LEN(physical_name) <= LEN(@directory)
                            OR CHARINDEX(N'/', physical_name, LEN(@directory) + 1) > 0
                     )
                    THEN 1 ELSE 0 END;
        """;

    public static string ConnectionSettings(IPAddress address, string host, string database, string password) =>
        new SqlConnectionStringBuilder
        {
            DataSource = $"tcp:{address},1433", InitialCatalog = database, UserID = User, Password = password,
            Encrypt = SqlConnectionEncryptOption.Mandatory, TrustServerCertificate = false, HostNameInCertificate = host,
            Pooling = false, ConnectRetryCount = 0, ConnectTimeout = 3, PersistSecurityInfo = false,
            ApplicationName = "SQL Incident Detector"
        }.ConnectionString;

    // Linux SqlClient (managed SNI) reports a refused connect as SqlException 0, provider error 35, with an empty
    // SocketException. Only then a direct TCP connect separates a stopped listener from any other failure.
    public static async Task<Signal> ClassifySqlFailure(Exception error, IPAddress address, int port,
        CancellationToken cancellation)
    {
        var signal = InterpretSqlError(error, DateTimeOffset.UtcNow);
        if (signal.Code != "sql-observation-unconfirmed")
            return signal;
        try
        {
            using var budget = Budget(cancellation, 2);
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(new IPEndPoint(address, port), budget.Token);
            return signal;
        }
        catch (SocketException refused) when (refused.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return new(Outcome.Failed, "connection-refused", DateTimeOffset.UtcNow);
        }
        catch (Exception unconfirmed) when (unconfirmed is SocketException or OperationCanceledException)
        {
            return signal;
        }
    }

    public static Signal InterpretSqlError(Exception error, DateTimeOffset at)
    {
        for (Exception? cause = error; cause is not null; cause = cause.InnerException)
        {
            if (cause is OperationCanceledException or TimeoutException or SqlException { Number: -2 })
                return Unknown("sql-timeout");
            if (cause is SocketException { SocketErrorCode: SocketError.ConnectionRefused } or
                SqlException { Number: 10061 })
                return new(Outcome.Failed, "connection-refused", at);
            if (cause is SqlException { Number: 18456 or 18452 })
                return Unknown("sql-login-rejected");
            if (cause is SocketException { SocketErrorCode: SocketError.HostUnreachable or SocketError.NetworkUnreachable })
                return Unknown("sql-network-unreachable");
            if (cause is AuthenticationException)
                return new(Outcome.Failed, "tls-handshake-failed", at);
        }
        return Unknown("sql-observation-unconfirmed");
    }

    private async Task<(Signal Database, Signal Kms)> Readiness(CancellationToken cancellation)
    {
        var unavailable = Unknown(readiness is null ? "ready-not-configured" : "ready-unavailable");
        if (readiness is null)
            return (unavailable, unavailable);
        try
        {
            using var budget = Budget(cancellation, 3);
            // Read bounded response bodies, including HTTP 503 readiness reports.
            using var response = await http.GetAsync(readiness, budget.Token);
            if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.ServiceUnavailable))
                return (unavailable, unavailable);
            using var body = await response.Content.ReadFromJsonAsync<JsonDocument>(cancellationToken: budget.Token);
            return body is null ? (unavailable, unavailable) : InterpretReadiness(body.RootElement);
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException or
            JsonException or InvalidOperationException or KeyNotFoundException)
        {
            return (unavailable, unavailable);
        }
    }

    public static (Signal Database, Signal Kms) InterpretReadiness(JsonElement payload)
    {
        var missing = Unknown("ready-check-missing");
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty("checks", out var checks) || checks.ValueKind != JsonValueKind.Array)
            return (missing, missing);

        Signal Read(string name)
        {
            var matches = checks.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object &&
                x.TryGetProperty("name", out var key) && key.ValueKind == JsonValueKind.String &&
                key.GetString() == name).Take(2).ToArray();
            if (matches.Length != 1 || !matches[0].TryGetProperty("status", out var status) ||
                status.ValueKind != JsonValueKind.String)
                return missing;
            return status.GetString() switch
            {
                "Healthy" => new(Outcome.Passed, "ready-check-healthy"),
                "Unhealthy" => new(Outcome.Failed, "ready-check-unhealthy"),
                _ => Unknown("ready-check-unconfirmed")
            };
        }

        return (Read("database"), Read("kms"));
    }

    private static CancellationTokenSource Budget(CancellationToken parent, int seconds)
    {
        var cancellation = CancellationTokenSource.CreateLinkedTokenSource(parent);
        cancellation.CancelAfter(TimeSpan.FromSeconds(seconds));
        return cancellation;
    }
}
