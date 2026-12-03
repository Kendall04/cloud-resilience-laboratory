using System.Diagnostics;
using Microsoft.Data.SqlClient;

namespace SqlBackup;

public sealed record SqlDatabaseFile(int Id, string Type, string Name, long Bytes);

public sealed class SqlFileLayout(string directory, Func<CancellationToken, Task> verifyStorage)
{
    public const string AppMount = "/var/opt/mssql/app-data";

    public static SqlFileLayout OnHost(Options options, bool writable) => new(Path.Combine(AppMount, "database"), async ct =>
    {
        using var verifier = new Process();
        verifier.StartInfo = new ProcessStartInfo("/usr/bin/python3")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true
        };
        verifier.StartInfo.Environment.Clear();
        verifier.StartInfo.Environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin";
        foreach (var argument in new[] {"-I", "-B", "/opt/terragrunt-demo/sql-backup/sql_storage.py",
            "verify", "--staging", options.StagingDirectory, "--staging", options.RestoreDirectory})
            verifier.StartInfo.ArgumentList.Add(argument);
        if (!writable) verifier.StartInfo.ArgumentList.Add("--read-only-data");

        if (!OperatingSystem.IsLinux() || !verifier.Start())
            throw new BackupFailure("SQL_DATA_MOUNT_REQUIRED");
        await verifier.StandardOutput.ReadToEndAsync(ct);
        await verifier.WaitForExitAsync(ct);
        if (verifier.ExitCode != 0) throw new BackupFailure("SQL_DATA_MOUNT_REQUIRED");
    });

    public async Task Verify(CancellationToken ct)
    {
        await verifyStorage(ct);
        Local.NoLinks(directory);
        if (!Directory.Exists(directory)) throw new BackupFailure("SQL_DATA_DIRECTORY_REQUIRED");
    }

    public string FilePath(string database, int id, string type)
    {
        Names.Database(database);
        return Path.Combine(directory, (id, type) switch
        {
            (1, "D") => database + ".mdf",
            (2, "L") => database + "_log.ldf",
            (> 1, "D") => database + "_data_" + id + ".ndf",
            (> 2, "L") => database + "_log_" + id + ".ldf",
            _ => throw new BackupFailure("UNEXPECTED_SQL_FILE_LAYOUT")
        });
    }

    public string[] Paths(string database, IReadOnlyList<SqlDatabaseFile> files)
    {
        if (files.Count is < 2 or > 32 || files.Select(file => file.Id).Distinct().Count() != files.Count ||
            !files.Any(file => file is { Id: 1, Type: "D" }) || !files.Any(file => file is { Id: 2, Type: "L" }) ||
            files.Any(file => file.Bytes <= 0))
            throw new BackupFailure("UNEXPECTED_SQL_FILE_LAYOUT");

        return files.Select(file => FilePath(database, file.Id, file.Type)).ToArray();
    }

    public void RequireAbsent(IEnumerable<string> files)
    {
        foreach (var file in files)
            if (File.Exists(file) || Directory.Exists(file) || new FileInfo(file).LinkTarget != null)
                throw new BackupFailure("SQL_DATA_FILE_ALREADY_EXISTS");
    }

    public void RequireExisting(IEnumerable<string> files)
    {
        foreach (var file in files)
            if (!File.Exists(file) || (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                throw new BackupFailure("SQL_DATA_FILE_MISSING_OR_LINKED");
    }

    public string[] AttachmentFiles(string database)
    {
        Names.Database(database);
        var primary = FilePath(database, 1, "D");
        var log = FilePath(database, 2, "L");
        var files = Directory.GetFileSystemEntries(directory);
        var secondary = System.Text.RegularExpressions.Regex.Escape(database) + @"_(?:data|log)_([1-9][0-9]*)\.(ndf|ldf)";
        if (!files.Contains(primary) || !files.Contains(log) || files.Length > 32 ||
            files.Any(file => file != primary && file != log &&
                !IsSecondaryFile(file)))
            throw new BackupFailure("UNEXPECTED_ATTACH_FILE_LAYOUT");
        RequireExisting(files);
        return [primary, log, .. files.Where(file => file != primary && file != log).Order(StringComparer.Ordinal)];

        bool IsSecondaryFile(string file)
        {
            var match = System.Text.RegularExpressions.Regex.Match(Path.GetFileName(file), "^" + secondary + "$");
            return match.Success && int.TryParse(match.Groups[1].Value, out var id) && id > 2 &&
                file == FilePath(database, id, match.Groups[2].Value == "ndf" ? "D" : "L");
        }
    }

    public static async Task<IReadOnlyList<SqlDatabaseFile>> CatalogFiles(SqlConnection connection, CancellationToken ct)
    {
        using var query = new SqlCommand("SELECT file_id,type_desc,physical_name,CONVERT(bigint,size)*8192 FROM sys.database_files ORDER BY file_id", connection);
        await using var reader = await query.ExecuteReaderAsync(ct);
        var files = new List<SqlDatabaseFile>();
        while (await reader.ReadAsync(ct))
        {
            var type = reader.GetString(1) switch { "ROWS" => "D", "LOG" => "L", _ => "" };
            files.Add(new(reader.GetInt32(0), type, reader.GetString(2), reader.GetInt64(3)));
        }
        return files;
    }

    public async Task VerifyCatalog(string database, SqlConnection connection, CancellationToken ct)
    {
        await Verify(ct);
        var files = await CatalogFiles(connection, ct);
        var paths = Paths(database, files);
        if (!files.Select(file => file.Name).SequenceEqual(paths, StringComparer.Ordinal))
            throw new BackupFailure("SQL_FILES_OUTSIDE_DATA_LAYOUT");
        RequireExisting(paths);
    }
}
