using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Amazon.CloudWatch;
using Amazon.DynamoDBv2;
using Amazon.EC2;
using Amazon.EventBridge;
using Amazon.EventBridge.Model;
using Amazon.Lambda.Core;
using Amazon.Lambda.Serialization.SystemTextJson;
using Amazon.SecretsManager;

[assembly: LambdaSerializer(typeof(DefaultLambdaJsonSerializer))]

namespace SqlIncidentDetector;

public sealed class Function
{
    private readonly string account = Setting("SQL_DETECTOR_ACCOUNT");
    private readonly string region = Setting("AWS_REGION");
    private readonly string rule = Setting("SQL_DETECTOR_RULE_ARN");
    private readonly string bus = Setting("SQL_DETECTOR_BUS");
    private readonly AmazonEventBridgeClient events = new(new AmazonEventBridgeConfig { MaxErrorRetry = 0 });
    private readonly CheckRunner runner;
    private readonly DiagnosisRunner diagnosis;
    private readonly WriterVerification verification;
    private readonly PromotionVerification promotionVerification;

    public Function()
    {
        using var ca = X509Certificate2.CreateFromPem(Setting("SQL_DETECTOR_CA_PEM"));
        var now = DateTime.UtcNow;
        if (ca.NotBefore.ToUniversalTime() > now || ca.NotAfter.ToUniversalTime() <= now ||
            !ca.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension => extension.CertificateAuthority) ||
            !ca.SubjectName.RawData.AsSpan().SequenceEqual(ca.IssuerName.RawData) ||
            Environment.GetEnvironmentVariable("SSL_CERT_FILE") != "/tmp/sql-detector-ca.pem")
            throw new InvalidOperationException("Probe trust configuration invalid");
        var store = new RegistryStore(new AmazonDynamoDBClient(new AmazonDynamoDBConfig { MaxErrorRetry = 0 }),
            Setting("SQL_DETECTOR_TABLE_ARN"));
        var interval = TimeSpan.FromMinutes(int.Parse(Setting("SQL_DETECTOR_INTERVAL"), CultureInfo.InvariantCulture));
        var threshold = int.Parse(Setting("SQL_DETECTOR_FAILURES"), CultureInfo.InvariantCulture);
        var readiness = Environment.GetEnvironmentVariable("SQL_DETECTOR_READINESS_URL");
        var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        {
            Timeout = TimeSpan.FromSeconds(3), MaxResponseContentBufferSize = 8192
        };
        var ec2 = new AmazonEC2Client(new AmazonEC2Config { MaxErrorRetry = 0 });
        var probe = new Probe(ec2,
            new AmazonCloudWatchClient(new AmazonCloudWatchConfig { MaxErrorRetry = 0 }),
            new AmazonSecretsManagerClient(new AmazonSecretsManagerConfig { MaxErrorRetry = 0 }), http,
            Setting("SQL_DETECTOR_VPC"), Setting("SQL_DETECTOR_SECRET_ARN"), Setting("SQL_DETECTOR_SECRET_VERSION"),
            Setting("SQL_DETECTOR_SERVER_NAME"), Setting("SQL_DETECTOR_DATABASE"),
            string.IsNullOrEmpty(readiness) ? null : new Uri(readiness));
        runner = new(store, new Detector(account, region, "dev", interval, threshold),
            probe.Observe, Publish, () => DateTimeOffset.UtcNow, interval);
        var control = new ControlPlaneProbe(ec2, region, () => DateTimeOffset.UtcNow);
        var host = new HostEvidence(Setting("SQL_DIAGNOSIS_DOCUMENT"), Setting("SQL_DIAGNOSIS_DOCUMENT_VERSION"));
        diagnosis = new(store, probe.Observe, control.Observe, host, account, region,
            "dev", interval, () => DateTimeOffset.UtcNow);
        verification = new(store, probe.VerifyApplication, probe.VerifyDataVolume, control.Observe,
            () => DateTimeOffset.UtcNow);
        promotionVerification = new(store, (writer, ct) => probe.VerifyApplication(writer, false, ct),
            probe.VerifyDataVolume, new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false, UseProxy = false
        }) { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 4096 });
    }

    public async Task<JsonElement?> Handle(JsonElement input, ILambdaContext context)
    {
        var operation = HostEvidence.String(input, "operation");
        try
        {
            // Leave time to return sanitized evidence if a dependency does not respond.
            using var cancellation = new CancellationTokenSource(
                TimeSpan.FromMilliseconds(Math.Max(1, context.RemainingTime.TotalMilliseconds - 1000)));
            if (operation == WriterVerification.Operation)
                return JsonSerializer.SerializeToElement(await verification.Run(input, cancellation.Token), Wire.Json);
            if (operation == PromotionVerification.Operation)
                return JsonSerializer.SerializeToElement(await promotionVerification.Run(input, cancellation.Token), Wire.Json);
            if (operation is DiagnosisRunner.Admit or DiagnosisRunner.Assess)
            {
                var assessment = await diagnosis.Run(input, cancellation.Token);
                var payload = JsonSerializer.SerializeToElement(assessment, Wire.Json);
                Console.WriteLine(payload.GetRawText());
                return payload;
            }
            if (!TrySchedule(input, account, region, rule, out var time))
            {
                Console.WriteLine("{\"status\":\"schedule-not-admitted\"}");
                return null;
            }
            var result = await runner.Check(time, cancellation.Token);
            Console.WriteLine(JsonSerializer.Serialize(result, Wire.Json));
        }
        catch (Exception)
        {
            Console.WriteLine("{\"status\":\"unknown\",\"reason\":\"check-incomplete\"}");
            if (operation is DiagnosisRunner.Admit or DiagnosisRunner.Assess or WriterVerification.Operation or
                PromotionVerification.Operation)
                throw new InvalidOperationException("SQL observation incomplete");
        }
        return null;
    }

    public static bool TrySchedule(JsonElement input, string account, string region, string rule,
        out DateTimeOffset time)
    {
        time = default;
        if (input.ValueKind != JsonValueKind.Object)
            return false;
        return StringValue("source") == "aws.events" && StringValue("detail-type") == "Scheduled Event" &&
            StringValue("account") == account && StringValue("region") == region &&
            input.TryGetProperty("resources", out var resources) && resources.ValueKind == JsonValueKind.Array &&
            resources.GetArrayLength() == 1 && resources[0].ValueKind == JsonValueKind.String &&
            resources[0].GetString() == rule && DateTimeOffset.TryParse(StringValue("time"),
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out time);

        string? StringValue(string key) => input.TryGetProperty(key, out var value) &&
            value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private async Task<bool> Publish(Incident incident, CancellationToken cancellation)
    {
        var response = await events.PutEventsAsync(new PutEventsRequest
        {
            Entries = [new()
            {
                EventBusName = bus, Source = Detector.IncidentSource, DetailType = Detector.IncidentType,
                Time = incident.LastObservedAt.UtcDateTime, Detail = JsonSerializer.Serialize(incident, Wire.Json)
            }]
        }, cancellation);
        return response.FailedEntryCount == 0 && response.Entries is { Count: 1 } &&
            !string.IsNullOrEmpty(response.Entries[0].EventId) && string.IsNullOrEmpty(response.Entries[0].ErrorCode);
    }

    private static string Setting(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ?
        value : throw new InvalidOperationException("Detector configuration incomplete");
}
