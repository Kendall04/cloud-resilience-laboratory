using Amazon;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.Runtime;
using Xunit;

namespace SqlIncidentDetector.Tests;

public sealed class RegistryStoreTests
{
    private const string Table = "arn:aws:dynamodb:us-east-1:111122223333:table/demo-dev-data-sql-writer-authority";
    private static readonly DateTimeOffset Time = DateTimeOffset.FromUnixTimeSeconds(1800000000);

    [Theory]
    [InlineData("null", "null", "null", false)]
    [InlineData("""{"token":{"execution_id":"one","version":3},"expires_at":1800000030}""", "null", "null", true)]
    [InlineData("""{"token":{"execution_id":"one","version":3},"expires_at":1799999999}""", "null", "null", false)]
    [InlineData("""{"token":{"execution_id":"one","version":3},"expires_at":1799999999}""", "{}", "null", true)]
    [InlineData("""{"token":{"execution_id":"one","version":3},"expires_at":1799999999}""", "null", "{}", true)]
    // A candidate being discarded: its incident lost the lease, the hold keeps the writer busy.
    [InlineData("null", "null", """{"promotion":null}""", true)]
    public async Task ReadsTheAuthorityWireFormatAndKeepsProtectedWorkBusy(
        string lease, string pending, string replacement, bool busy)
    {
        using var client = new FakeDynamo
        {
            Result = new GetItemResponse
            {
                Item = new()
                {
                    ["schema_version"] = new() { N = "2" },
                    ["revision"] = new() { N = "7" },
                    ["state"] = new() { S = $$"""
                        {"writer":{"instance_id":"i-0123456789abcdef0","availability_zone":"us-east-1a",
                        "provisioning_id":"bootstrap-primary","root_volume_id":"vol-0123456789abcdef0",
                        "data_volume_id":"vol-2123456789abcdef0"},"generation":2,"authority_version":3,
                        "lease":{{lease}},"pending":{{pending}},"replacement":{{replacement}}}
                        """ }
                }
            }
        };
        var store = new RegistryStore(client, Table);
        var registry = await store.GetWriter(Time, CancellationToken.None);

        Assert.True(client.Get!.ConsistentRead);
        Assert.Equal("sql-primary", client.Get.Key["writer_key"].S);
        Assert.Equal(Table, client.Get.TableName);
        Assert.NotNull(registry);
        Assert.Equal(7, registry!.Revision);
        Assert.Equal(3, registry.AuthorityVersion);
        Assert.Equal("vol-2123456789abcdef0", registry.Writer.DataVolumeId);
        Assert.Equal("bootstrap-primary", registry.Writer.ProvisioningId);
        Assert.Equal(busy, registry.Busy);
    }

    [Theory]
    [InlineData("null", """{"promotion":{"step":"fence-source"}}""")]
    [InlineData("{}", "null")]
    public async Task RejectsAPromotionOrPendingEffectWithoutALease(string pending, string replacement)
    {
        using var client = new FakeDynamo
        {
            Result = new GetItemResponse
            {
                Item = new()
                {
                    ["schema_version"] = new() { N = "2" },
                    ["revision"] = new() { N = "7" },
                    ["state"] = new() { S = $$"""
                        {"writer":{"instance_id":"i-0123456789abcdef0","availability_zone":"us-east-1a",
                        "provisioning_id":"bootstrap-primary","root_volume_id":"vol-0123456789abcdef0",
                        "data_volume_id":"vol-2123456789abcdef0"},"generation":2,"authority_version":3,
                        "lease":null,"pending":{{pending}},"replacement":{{replacement}}}
                        """ }
                }
            }
        };
        var store = new RegistryStore(client, Table);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.GetWriter(Time, CancellationToken.None));
    }

    [Fact]
    public async Task TransactionChecksWriterRevisionAndUpdatesOnlyDetectorRow()
    {
        using var client = new FakeDynamo();
        var store = new RegistryStore(client, Table);
        var writer = new Writer("i-0123456789abcdef0", "us-east-1a", "bootstrap-primary", "vol-0123456789abcdef0", "vol-2123456789abcdef0");
        var registry = new Registry(5, writer, 2, 1, false);
        var state = new DetectionState(3, writer, 2, 1, Time, Outcome.Unknown, null, 0, null, null, null, false);
        Assert.True(await store.TrySave(registry, 2, state, CancellationToken.None));

        var entries = client.Write!.TransactItems;
        Assert.Equal(2, entries.Count);
        Assert.Equal(Table, entries[0].ConditionCheck.TableName);
        Assert.Equal("sql-primary", entries[0].ConditionCheck.Key["writer_key"].S);
        Assert.Equal("5", entries[0].ConditionCheck.ExpressionAttributeValues[":current"].N);
        Assert.Equal("sql-primary-detector", entries[1].Put.Item["writer_key"].S);
        Assert.Equal("2", entries[1].Put.ExpressionAttributeValues[":expected"].N);
        Assert.Null(entries[0].Put);
        Assert.Null(entries[1].ConditionCheck);
    }

    [Theory]
    [InlineData("commissioning")]
    [InlineData("retiring")]
    [InlineData("retired")]
    public async Task DoesNotObserveAWriterReservedForRetirement(string lifecycle)
    {
        using var client = new FakeDynamo
        {
            Result = new GetItemResponse
            {
                Item = new()
                {
                    ["schema_version"] = new() { N = "2" },
                    ["state"] = new() { S = $$"""{"lifecycle":"{{lifecycle}}"}""" }
                }
            }
        };
        Assert.Null(await new RegistryStore(client, Table).GetWriter(Time, CancellationToken.None));
    }

    private sealed class FakeDynamo() : AmazonDynamoDBClient(
        new BasicAWSCredentials("offline-test", "offline-test"), RegionEndpoint.USEast1)
    {
        public GetItemRequest? Get;
        public TransactWriteItemsRequest? Write;
        public GetItemResponse Result = new();

        public override Task<GetItemResponse> GetItemAsync(GetItemRequest request, CancellationToken cancellationToken)
        {
            Get = request;
            return Task.FromResult(Result);
        }

        public override Task<TransactWriteItemsResponse> TransactWriteItemsAsync(
            TransactWriteItemsRequest request, CancellationToken cancellationToken)
        {
            Write = request;
            return Task.FromResult(new TransactWriteItemsResponse());
        }
    }
}
