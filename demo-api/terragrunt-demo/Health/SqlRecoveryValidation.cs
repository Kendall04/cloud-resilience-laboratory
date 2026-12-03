using System.Net;
using System.Net.Sockets;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using terragrunt_demo.Data;
using terragrunt_demo.Services;

namespace terragrunt_demo.Health;

public sealed record SqlRecoveryCheck(string Address, string Nonce, bool Write);

public static class SqlRecoveryValidation
{
    public const int Port = 8081;
    public const string Host = "sql.demo.internal";
    public const string Endpoint = "tcp:" + Host + ",1433";
    public const string Path = "/internal/sql-recovery/verify";

    public static async Task<IResult> Verify(HttpContext http, SqlRecoveryCheck input, AppDbContext runtime,
        IEncryptionService encryption, HealthCheckService health, ILoggerFactory logs)
    {
        if (http.Connection.LocalPort != Port)
            return Results.NotFound();
        if (!IPAddress.TryParse(input.Address, out var expected) ||
            expected.AddressFamily != AddressFamily.InterNetwork || expected.ToString() != input.Address ||
            input.Nonce is not { Length: 64 } || input.Nonce.Any(ch => !char.IsAsciiHexDigitLower(ch)))
            return Results.BadRequest();

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted);
        budget.CancelAfter(TimeSpan.FromSeconds(9));
        var ct = budget.Token;
        try
        {
            var resolved = await Dns.GetHostAddressesAsync(Host, AddressFamily.InterNetwork, ct);
            if (resolved.Length != 1 || !expected.Equals(resolved[0]))
                return Failed("dns-not-converged");
            var settings = runtime.Database.GetConnectionString()!;
            await using var pooled = new SqlConnection(settings);
            string? pooledAddress;
            try
            {
                pooledAddress = await ConnectedAddress(pooled, ct);
            }
            catch (SqlException)
            {
                SqlConnection.ClearPool(pooled);
                return Failed("runtime-pool-unconfirmed");
            }
            if (pooledAddress != input.Address)
            {
                SqlConnection.ClearPool(pooled);
                return Failed("runtime-pool-address-mismatch");
            }
            await pooled.CloseAsync();
            var fresh = new SqlConnectionStringBuilder(settings)
            {
                Pooling = false, ConnectRetryCount = 0, ConnectTimeout = 3
            };
            await using var connection = new SqlConnection(fresh.ConnectionString);
            if (await ConnectedAddress(connection, ct) != input.Address)
                return Failed("physical-connection-address-mismatch");
            var checks = await health.CheckHealthAsync(check => check.Tags.Contains("ready"), ct);
            if (!checks.Entries.TryGetValue("database", out var database) || database.Status != HealthStatus.Healthy)
                return Failed("runtime-sql-readiness-failed");
            if (!checks.Entries.TryGetValue("kms", out var kms) || kms.Status != HealthStatus.Healthy)
                return Failed("runtime-kms-readiness-failed");

            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlServer(connection).Options);
            var sample = await db.DemoTexts.AsNoTracking().OrderBy(text => text.Id)
                .Select(text => text.Text).FirstOrDefaultAsync(ct);
            if (sample is not null)
                await encryption.DecryptAsync(sample, ct);
            if (input.Write)
            {
                // Every attempt rolls back. A client timeout can never leave a duplicate synthetic row.
                await using var transaction = await db.Database.BeginTransactionAsync(ct);
                var payload = "sql-recovery-" + input.Nonce;
                var row = new DemoText { Text = await encryption.EncryptAsync(payload, ct), CreatedAt = DateTime.UtcNow };
                db.DemoTexts.Add(row);
                await db.SaveChangesAsync(ct);
                var cipher = await db.DemoTexts.AsNoTracking().Where(text => text.Id == row.Id)
                    .Select(text => text.Text).SingleAsync(ct);
                if (await encryption.DecryptAsync(cipher, ct) != payload)
                    return Failed("synthetic-roundtrip-mismatch");
                await transaction.RollbackAsync(ct);
            }
            return Results.Ok(new { status = "verified", writerAddress = input.Address, input.Nonce,
                taskAddress = http.Connection.LocalIpAddress?.MapToIPv4().ToString(), recoveredRow = sample is not null,
                writeRolledBack = input.Write });
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            logs.CreateLogger(nameof(SqlRecoveryValidation)).LogWarning(
                "SQL recovery validation did not complete ({FailureType})", exception.GetType().Name);
            return Failed("runtime-validation-unconfirmed");
        }
    }

    private static IResult Failed(string reason) =>
        Results.Json(new { status = "unverified", reason }, statusCode: StatusCodes.Status503ServiceUnavailable);

    private static async Task<string?> ConnectedAddress(SqlConnection connection, CancellationToken ct)
    {
        await connection.OpenAsync(ct);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT CONVERT(varchar(48), CONNECTIONPROPERTY('local_net_address'));";
        command.CommandTimeout = 2;
        return await command.ExecuteScalarAsync(ct) as string;
    }
}
