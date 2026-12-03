using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;

namespace SqlIncidentDetector.Tests;

public sealed class PromotionVerificationTests
{
    private static readonly Writer Candidate = new("i-0123456789abcdef0", "us-east-1a", "candidate",
        "vol-0123456789abcdef0", "vol-2123456789abcdef0");
    private const string Nonce = "abababababababababababababababababababababababababababababababab";
    private static readonly JsonElement Input = JsonSerializer.SerializeToElement(new
    {
        writer = Candidate, generation = 2, authorityVersion = 6, address = "10.0.0.5", nonce = Nonce,
        tasks = new[]
        {
            new { arn = "arn:aws:ecs:us-east-1:111122223333:task/demo/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                address = "10.0.0.8" },
            new { arn = "arn:aws:ecs:us-east-1:111122223333:task/demo/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                address = "10.0.0.9" }
        }
    }, new JsonSerializerOptions(JsonSerializerDefaults.Web));

    [Theory]
    [InlineData("verified", "verified", true, false)]
    [InlineData("stale-connection", "unverified", true, false)]
    [InlineData("kms-failed", "unverified", true, false)]
    [InlineData("verified", "unverified", false, false)]
    [InlineData("verified", "unverified", true, true)]
    public async Task RequiresTheNewPhysicalWriterAndEveryTaskBeforeAcceptingTheRoundTrip(
        string taskMode, string expected, bool tlsOk, bool authorityChanged)
    {
        var store = new WriterStore { ChangeAfterRead = authorityChanged };
        var handler = new Responses(taskMode);
        using var http = new HttpClient(handler);
        var verification = new PromotionVerification(store,
            (_, _) => Task.FromResult(new WriterApplication(
                new Signal(tlsOk ? Outcome.Passed : Outcome.Failed, tlsOk ? "sql-ok" : "tls-handshake-failed"), true, false)),
            (_, _) => Task.FromResult(true), http);

        var output = JsonSerializer.SerializeToElement(await verification.Run(Input, CancellationToken.None));
        Assert.Equal(expected, output.GetProperty("status").GetString());
        Assert.Equal(tlsOk ? 2 : 0, handler.Calls);
        if (expected == "verified")
            Assert.True(output.GetProperty("syntheticRolledBack").GetBoolean());
    }

    private sealed class WriterStore : IDetectionStore
    {
        private int reads;
        public bool ChangeAfterRead { get; init; }
        public Task<Registry?> GetWriter(DateTimeOffset now, CancellationToken ct) =>
            Task.FromResult<Registry?>(new(ChangeAfterRead ? Interlocked.Increment(ref reads) : 1, Candidate, 2, 6, true));
        public Task<DetectionState?> GetDetection(CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> TrySave(Registry registry, long? expected, DetectionState state, CancellationToken ct) =>
            throw new NotSupportedException();
    }

    private sealed class Responses(string mode) : HttpMessageHandler
    {
        private int calls;
        public int Calls => calls;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref calls);
            Assert.Equal(8081, request.RequestUri!.Port);
            Assert.Equal("/internal/sql-recovery/verify", request.RequestUri.AbsolutePath);
            var payload = await request.Content!.ReadFromJsonAsync<JsonElement>(cancellationToken: ct);
            var write = payload.GetProperty("write").GetBoolean();
            Assert.Equal(request.RequestUri.Host == "10.0.0.8", write);
            if (mode == "kms-failed" && !write)
                return new(HttpStatusCode.ServiceUnavailable);
            return new(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new { status = "verified", nonce = Nonce, taskAddress = request.RequestUri.Host,
                    writerAddress = mode == "stale-connection" ? "10.0.0.2" : "10.0.0.5",
                    recoveredRow = true, writeRolledBack = write })
            };
        }
    }
}
