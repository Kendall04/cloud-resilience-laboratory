using System.Globalization;
using System.Text.Json;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;

namespace SqlIncidentDetector;

public sealed class RegistryStore(IAmazonDynamoDB client, string table) : IDetectionStore
{
    private const string WriterKey = "sql-primary";
    private const string DetectorKey = "sql-primary-detector";

    private static AttributeValue S(string value) => new() { S = value };
    private static AttributeValue N(long value) => new() { N = value.ToString(CultureInfo.InvariantCulture) };
    private static Dictionary<string, AttributeValue> Key(string value) => new() { ["writer_key"] = S(value) };

    private async Task<Dictionary<string, AttributeValue>?> Load(string key, CancellationToken cancellation)
    {
        var response = await client.GetItemAsync(new GetItemRequest
        {
            TableName = table, Key = Key(key), ConsistentRead = true
        }, cancellation);
        return response.Item is { Count: > 0 } ? response.Item : null;
    }

    public async Task<Registry?> GetWriter(DateTimeOffset now, CancellationToken cancellation)
    {
        var item = await Load(WriterKey, cancellation);
        if (item is null)
            return null;
        if (item["schema_version"].N != "2")
            throw new InvalidDataException("Unsupported registry schema");
        using var payload = JsonDocument.Parse(item["state"].S);
        var root = payload.RootElement;
        if (root.TryGetProperty("lifecycle", out var lifecycle) && lifecycle.ValueKind != JsonValueKind.Null)
        {
            // A first writer being commissioned or a writer being retired is not observed for incidents.
            if (lifecycle.GetString() is "commissioning" or "retiring" or "retired")
                return null;
            throw new InvalidDataException("Unsupported writer lifecycle");
        }
        var writer = root.GetProperty("writer");
        var identity = new Writer(writer.GetProperty("instance_id").GetString()!,
            writer.GetProperty("availability_zone").GetString()!, writer.GetProperty("provisioning_id").GetString()!,
            writer.GetProperty("root_volume_id").GetString()!, writer.GetProperty("data_volume_id").GetString()!);
        var generation = root.GetProperty("generation").GetInt64();
        var version = root.GetProperty("authority_version").GetInt64();
        var revision = long.Parse(item["revision"].N, CultureInfo.InvariantCulture);
        if (generation < 1 || version < 0 || revision < 1 || !identity.IsValid())
            throw new InvalidDataException("Invalid writer record");

        var lease = root.GetProperty("lease");
        var pending = root.GetProperty("pending").ValueKind != JsonValueKind.Null;
        var replacement = root.GetProperty("replacement").ValueKind != JsonValueKind.Null;
        // Without a lease, a hold is only the candidate a discardCandidate reservation is removing: it has no
        // promotion, and it keeps the writer busy until the discard ends.
        var promoting = replacement && root.GetProperty("replacement").TryGetProperty("promotion", out var promotion) &&
            promotion.ValueKind != JsonValueKind.Null;
        if ((pending || promoting) && lease.ValueKind == JsonValueKind.Null)
            throw new InvalidDataException("Protected work without owner");
        if (lease.ValueKind != JsonValueKind.Null && lease.GetProperty("token").GetProperty("version").GetInt64() != version)
            throw new InvalidDataException("Invalid authority version");
        var busy = pending || replacement ||
            (lease.ValueKind != JsonValueKind.Null &&
            lease.GetProperty("expires_at").GetInt64() > now.ToUnixTimeSeconds());
        return new(revision, identity, generation, version, busy);
    }

    public async Task<DetectionState?> GetDetection(CancellationToken cancellation)
    {
        var item = await Load(DetectorKey, cancellation);
        if (item is null)
            return null;
        if (item["schema_version"].N != "2")
            throw new InvalidDataException("Unsupported detector schema");
        var state = JsonSerializer.Deserialize<DetectionState>(item["state"].S, Wire.Json);
        if (state is null || state.Writer?.IsValid() != true || state.Revision < 1 ||
            N(state.Revision).N != item["revision"].N)
            throw new InvalidDataException("Invalid detector record");
        return state;
    }

    public async Task<bool> TrySave(Registry authority, long? expected, DetectionState state,
        CancellationToken cancellation)
    {
        var update = new Put
        {
            TableName = table, Item = Key(DetectorKey),
            ConditionExpression = expected.HasValue ? "#rev = :expected" : "attribute_not_exists(writer_key)"
        };
        update.Item["schema_version"] = N(2);
        update.Item["revision"] = N(state.Revision);
        update.Item["state"] = S(JsonSerializer.Serialize(state, Wire.Json));
        if (expected.HasValue)
        {
            update.ExpressionAttributeNames = new() { ["#rev"] = "revision" };
            update.ExpressionAttributeValues = new() { [":expected"] = N(expected.Value) };
        }
        try
        {
            await client.TransactWriteItemsAsync(new TransactWriteItemsRequest
            {
                TransactItems =
                [
                    new() { ConditionCheck = new()
                    {
                        TableName = table, Key = Key(WriterKey), ConditionExpression = "#rev = :current",
                        ExpressionAttributeNames = new() { ["#rev"] = "revision" },
                        ExpressionAttributeValues = new() { [":current"] = N(authority.Revision) }
                    }},
                    new() { Put = update }
                ]
            }, cancellation);
            return true;
        }
        catch (TransactionCanceledException error) when (
            error.CancellationReasons?.Any(reason => reason.Code is "ConditionalCheckFailed" or "TransactionConflict") == true)
        {
            return false;
        }
    }
}
