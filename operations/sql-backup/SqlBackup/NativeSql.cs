using System.Diagnostics;
using Microsoft.Data.SqlClient;

namespace SqlBackup;

public sealed class NativeSql(string backupConnection, string verifierConnection, string restoreConnection, int timeout, bool allowLoopbackUntrusted = false, SqlFileLayout? layout = null) : ISqlEngine
{
    private async Task<SqlConnection> Open(string connection, string database, CancellationToken ct)
    {
        var builder = new SqlConnectionStringBuilder(connection) { InitialCatalog = database };
        if (builder.Encrypt != SqlConnectionEncryptOption.Strict)
            builder.Encrypt = SqlConnectionEncryptOption.Mandatory;
        var host = builder.DataSource.Split(',')[0];
        if (builder.TrustServerCertificate && (!allowLoopbackUntrusted || host is not ("127.0.0.1" or "localhost" or "::1"))) throw new BackupFailure("UNTRUSTED_SQL_CERTIFICATE_DENIED");
        var result = new SqlConnection(builder.ConnectionString); await result.OpenAsync(ct); return result;
    }
    private SqlCommand Command(SqlConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        var command = new SqlCommand(sql, connection) { CommandTimeout = timeout };
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return command;
    }
    public async Task<SqlInfo> Describe(string database, CancellationToken ct)
    {
        Names.Database(database);
        await using var connection = await Open(backupConnection, database, ct);
        if (layout != null) await layout.VerifyCatalog(database, connection, ct);
        using var command = Command(connection, "SELECT CONVERT(varchar(30),SERVERPROPERTY('ProductVersion')),CONVERT(int,SERVERPROPERTY('EngineEdition')),(SELECT SUM(CONVERT(bigint,size)*8192) FROM sys.database_files),CONVERT(varchar(30),DATABASEPROPERTYEX(DB_NAME(),'Recovery'))");
        await using var rows = await command.ExecuteReaderAsync(ct); await rows.ReadAsync(ct);
        if (rows.GetInt32(1) != 4) throw new BackupFailure("EXPRESS_EDITION_REQUIRED");
        return new(rows.GetString(0), rows.GetInt64(2), rows.GetString(3));
    }
    public async Task Backup(string database, string file, CancellationToken ct)
    {
        await using var connection = await Open(backupConnection, database, ct);
        if (layout != null) await layout.VerifyCatalog(database, connection, ct);
        using var command = Command(connection, $"BACKUP DATABASE {Names.Quote(database)} TO DISK=@file WITH COPY_ONLY,CHECKSUM,STOP_ON_ERROR,NO_COMPRESSION", ("@file", file));
        await command.ExecuteNonQueryAsync(ct);
    }
    public StageTimings Stages { get; } = new();

    public async Task Verify(string database, string file, CancellationToken ct)
    {
        await using var connection = await Open(verifierConnection, "master", ct);
        try
        {
            var watch = Stopwatch.StartNew();
            using (var command = Command(connection, "RESTORE HEADERONLY FROM DISK=@file", ("@file", file)))
            await using (var rows = await command.ExecuteReaderAsync(ct))
            {
                // A truncated file can return a header row of NULLs: only exact values pass.
                bool Has(string column, object expected) => rows[column] is not DBNull and var value &&
                    Convert.ChangeType(value, expected.GetType(), System.Globalization.CultureInfo.InvariantCulture).Equals(expected);
                if (!await rows.ReadAsync(ct) || !Has("BackupType", 1) || !Has("Position", 1) || !Has("DatabaseName", database) ||
                    !Has("HasBackupChecksums", true) || !Has("IsCopyOnly", true) || !Has("SoftwareVersionMajor", 16) ||
                    !Has("IsDamaged", false) || await rows.ReadAsync(ct))
                    throw new BackupFailure("NATIVE_HEADER_REJECTED");
            }
            Stages.Add("header", watch);
            watch = Stopwatch.StartNew();
            using var verify = Command(connection, "RESTORE VERIFYONLY FROM DISK=@file WITH CHECKSUM,STOP_ON_ERROR", ("@file", file));
            await verify.ExecuteNonQueryAsync(ct);
            Stages.Add("verifyOnly", watch);
        }
        catch (SqlException error) when (!ct.IsCancellationRequested &&
            VerifyFailure(error.Errors.Cast<SqlError>().Select(item => item.Number).ToArray()) is { } code)
        {
            throw new BackupFailure(code);
        }
    }

    // SQL ends RESTORE HEADERONLY/VERIFYONLY with the generic 3013 for any cause; the
    // accompanying error says why. Access and read failures take precedence because
    // a failed read cannot prove anything about the backup content.
    private static readonly int[] AccessErrors = [262, 3201, 3203, 3634, 15247];
    private static readonly int[] MediaErrors = [3182, 3183, 3186, 3187, 3188, 3189, 3241, 3242, 3243, 3254, 3256, 3266, 3287];
    public static string? VerifyFailure(IReadOnlyCollection<int> errors) =>
        !errors.Contains(3013) ? null // Client timeouts and broken connections stay unclassified.
        : errors.Any(AccessErrors.Contains) ? "NATIVE_VERIFY_ACCESS_FAILED"
        : errors.Any(MediaErrors.Contains) ? "NATIVE_VERIFYONLY_FAILED"
        : null;
    public async Task<long> Restore(string database, string file, string target, CancellationToken ct)
    {
        Names.Database(target);
        if (target != database && !target.StartsWith(database + "_restore_", StringComparison.Ordinal))
            throw new BackupFailure("RESTORE_TARGET_DENIED");
        var filesLayout = layout ?? throw new BackupFailure("SQL_DATA_LAYOUT_REQUIRED");
        await filesLayout.Verify(ct);
        await using var connection = await Open(restoreConnection, "master", ct);
        await RequireAbsentDatabase(connection, target, ct);
        var files = new List<SqlDatabaseFile>();
        using (var list = Command(connection, "RESTORE FILELISTONLY FROM DISK=@file", ("@file", file)))
        await using (var rows = await list.ExecuteReaderAsync(ct))
            while (await rows.ReadAsync(ct))
                files.Add(new(Convert.ToInt32(rows["FileId"]), (string)rows["Type"], (string)rows["LogicalName"],
                    Convert.ToInt64(rows["Size"])));

        var paths = filesLayout.Paths(target, files);
        Local.Space(Path.GetDirectoryName(paths[0])!, checked(files.Sum(item => item.Bytes) + 268435456));
        var moves = files.Select((item, index) => $"MOVE {Literal(item.Name)} TO @path{index}").ToArray();
        var parameters = new List<(string Name, object Value)> { ("@file", file) };
        parameters.AddRange(paths.Select((path, index) => ($"@path{index}", (object)path)));
        await filesLayout.Verify(ct);
        filesLayout.RequireAbsent(paths);
        var watch = Stopwatch.StartNew();
        using (var restore = Command(connection,
            $"RESTORE DATABASE {Names.Quote(target)} FROM DISK=@file WITH {string.Join(",", moves)},CHECKSUM,STOP_ON_ERROR,RECOVERY",
            parameters.ToArray()))
            await restore.ExecuteNonQueryAsync(ct);
        Stages.Add("restore", watch);

        await VerifyDatabaseLayout(target, ct);
        await CheckIntegrity(connection, target, ct);
        using var read = Command(connection, $"SELECT COUNT_BIG(*) FROM {Names.Quote(target)}.dbo.DemoTexts WHERE Id IS NOT NULL AND Text IS NOT NULL AND CreatedAt IS NOT NULL");
        return Convert.ToInt64(await read.ExecuteScalarAsync(ct));
    }

    public async Task InitializeDatabase(string database, bool attach, CancellationToken ct)
    {
        var name = Names.Quote(database);
        var filesLayout = layout ?? throw new BackupFailure("SQL_DATA_LAYOUT_REQUIRED");
        await filesLayout.Verify(ct);
        await using var connection = await Open(restoreConnection, "master", ct);
        await RequireAbsentDatabase(connection, database, ct);

        string statement;
        if (attach)
        {
            var files = filesLayout.AttachmentFiles(database);
            var paths = files.Select(path => $"(FILENAME={Literal(path)})");
            statement = $"CREATE DATABASE {name} ON {string.Join(",", paths)} FOR ATTACH";
        }
        else
        {
            var data = filesLayout.FilePath(database, 1, "D");
            var log = filesLayout.FilePath(database, 2, "L");
            filesLayout.RequireAbsent([data, log]);
            if (Directory.EnumerateFileSystemEntries(Path.GetDirectoryName(data)!).Any())
                throw new BackupFailure("NEW_DATABASE_DIRECTORY_NOT_EMPTY");
            statement = $"CREATE DATABASE {name} ON PRIMARY (NAME={Literal(database)},FILENAME={Literal(data)}) " +
                $"LOG ON (NAME={Literal(database + "_log")},FILENAME={Literal(log)})";
        }

        await filesLayout.Verify(ct);
        var watch = Stopwatch.StartNew();
        using (var create = Command(connection, statement)) await create.ExecuteNonQueryAsync(ct);
        Stages.Add(attach ? "attach" : "create", watch);
        await VerifyDatabaseLayout(database, ct);
        await CheckIntegrity(connection, database, ct);
    }

    public async Task VerifyDatabaseLayout(string database, CancellationToken ct)
    {
        var filesLayout = layout ?? throw new BackupFailure("SQL_DATA_LAYOUT_REQUIRED");
        var watch = Stopwatch.StartNew();
        await using var connection = await Open(restoreConnection, database, ct);
        await filesLayout.VerifyCatalog(database, connection, ct);
        Stages.Add("layout", watch);
    }

    private async Task RequireAbsentDatabase(SqlConnection connection, string name, CancellationToken ct)
    {
        using var exists = Command(connection, "SELECT DB_ID(@target)", ("@target", name));
        if (await exists.ExecuteScalarAsync(ct) is not DBNull) throw new BackupFailure("RESTORE_DATABASE_EXISTS");
    }

    private async Task CheckIntegrity(SqlConnection connection, string database, CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        using var check = Command(connection, $"DBCC CHECKDB ({Names.Quote(database)}) WITH NO_INFOMSGS,ALL_ERRORMSGS");
        await check.ExecuteNonQueryAsync(ct);
        Stages.Add("checkdb", watch);
    }

    private static string Literal(string value) => "N'" + value.Replace("'", "''") + "'";
}
