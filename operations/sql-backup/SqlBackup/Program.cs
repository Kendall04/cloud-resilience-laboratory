using System.Text.Json;

namespace SqlBackup;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            // Metadata only: bind published binaries without credentials or AWS.
            if (args.Length > 0 && args[0] == "build-info")
            {
                if (args.Length != 1) throw new BackupFailure("INVALID_ARGUMENT");
                var version = System.Reflection.CustomAttributeExtensions.GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(Program).Assembly)?.InformationalVersion ?? "UNBOUND";
                var suffix = version.Split('+').Last();
                var commit = System.Text.RegularExpressions.Regex.IsMatch(suffix, "^[a-f0-9]{40}$") ? suffix : "UNBOUND";
                Console.WriteLine(JsonSerializer.Serialize(new { Component = "SqlBackup", SourceCommit = commit, InformationalVersion = version }));
                return 0;
            }
            if (args.Length < 3 || !new[] {"backup", "restore", "check", "replay-check", "cleanup", "cloud-preview", "initialize-database", "attach-database", "verify-database-layout"}.Contains(args[0])) throw new BackupFailure("USAGE_REQUIRED");
            var values = new Dictionary<string, string>(); bool aws = false, ec2Role = false;
            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "--aws") { if (aws) throw new BackupFailure("DUPLICATE_ARGUMENT"); aws = true; continue; }
                if (args[i] == "--ec2-role") { if (ec2Role) throw new BackupFailure("DUPLICATE_ARGUMENT"); ec2Role = true; continue; }
                if (!new[] {"--config", "--manifest-key", "--manifest-version", "--target", "--expected-up", "--receipts"}.Contains(args[i]) || i + 1 >= args.Length || !values.TryAdd(args[i], args[++i])) throw new BackupFailure("INVALID_ARGUMENT");
            }
            if (!values.TryGetValue("--config", out var config)) throw new BackupFailure("CONFIG_REQUIRED");
            var options = JsonFiles.Read<Options>(config); options.Validate();
            if (ec2Role && !aws) throw new BackupFailure("EXPLICIT_AWS_GATE_REQUIRED");
            if (args[0] == "cloud-preview") { Console.WriteLine(JsonSerializer.Serialize(CloudPreview.Render(options), JsonFiles.Format)); return 0; }
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(options.TimeoutSeconds));
            var ct = deadline.Token;
            if (args[0] == "replay-check" && (aws || ec2Role)) throw new BackupFailure("REPLAY_NO_CLOUD");
            if (args[0] == "check" && values.GetValueOrDefault("--expected-up") == "false")
            { Console.WriteLine(JsonSerializer.Serialize(new Health("MAINTENANCE", "NOT_EXPECTED_UP"))); return 0; }
            var sqlAction = args[0] is "backup" or "restore" or "initialize-database" or "attach-database" or "verify-database-layout";
            var layout = sqlAction || args[0] == "cleanup"
                ? SqlFileLayout.OnHost(options, writable: args[0] is not ("backup" or "cleanup")) : null;
            if (layout != null) await layout.Verify(ct);
            if (sqlAction && args[0] is not ("backup" or "restore") && (aws || ec2Role))
                throw new BackupFailure("STRICT_LOCAL_DATABASE_OPERATION_REQUIRED");
            IStore? store = args[0] == "replay-check"
                ? ReceiptReplayStore.Load(options, values.GetValueOrDefault("--receipts") ?? throw new BackupFailure("RECEIPTS_REQUIRED"))
                : aws ? await S3Store.Connect(options, ec2Role, ct) : null;
            NativeSql? engine = null;
            if (sqlAction)
            {
                string Credential(string name) => Environment.GetEnvironmentVariable(name) ?? throw new BackupFailure("SQL_CREDENTIAL_REQUIRED");
                engine = args[0] == "backup" ? new(Credential("SQL_BACKUP_CONNECTION_STRING"), Credential("SQL_VERIFY_CONNECTION_STRING"), "", options.TimeoutSeconds, layout: layout)
                    : new("", Credential("SQL_RESTORE_CONNECTION_STRING"), Credential("SQL_RESTORE_CONNECTION_STRING"), options.TimeoutSeconds, layout: layout);
            }
            if (args[0] is "initialize-database" or "attach-database" or "verify-database-layout")
            {
                if (args[0] == "verify-database-layout")
                    await engine!.VerifyDatabaseLayout(options.Database, ct);
                else
                    await engine!.InitializeDatabase(options.Database, args[0] == "attach-database", ct);
                Console.WriteLine(JsonSerializer.Serialize(new { Status = "SQL_DATA_LAYOUT_VERIFIED", StagesMs = engine.Stages.Milliseconds }));
                return 0;
            }
            var protocol = new Protocol(options, engine, store, args[0] == "backup" ? WriterLineage.Load(WriterLineage.HostPath) : null);
            if (args[0] == "cleanup")
            {
                if (!aws) throw new BackupFailure("REMOTE_STORAGE_REQUIRED_FOR_CLEANUP");
                var cleanup = await protocol.Cleanup(ct);
                Console.WriteLine(JsonSerializer.Serialize(cleanup));
                return cleanup.UnconfirmedBackups == 0 ? 0 : 1;
            }
            if (args[0] == "backup")
            {
                var receipt = await protocol.Backup(ct);
                Console.WriteLine(JsonSerializer.Serialize(new { Status = receipt == null ? "LOCAL_VERIFIED" : "REMOTE_VERIFIED", Receipt = receipt }, JsonFiles.Format));
            }
            else if (args[0] == "restore")
            {
                if (!aws) throw new BackupFailure("EXACT_REMOTE_RESTORE_REQUIRED");
                var rows = await protocol.Restore(values["--manifest-key"], values["--manifest-version"], values.GetValueOrDefault("--target", options.Database), ct);
                Console.WriteLine(JsonSerializer.Serialize(new { Status = "RESTORED_CHECKDB_READABLE", Rows = rows,
                    StagesMs = StageTimings.Merge(protocol.Stages, engine!.Stages) }));
            }
            else
            {
                if (!values.TryGetValue("--expected-up", out var expected) || !bool.TryParse(expected, out var up)) throw new BackupFailure("EXPECTED_UP_REQUIRED");
                var health = await protocol.Check(up, ct);
                if (args[0] == "replay-check") Console.WriteLine(JsonSerializer.Serialize(new { Evaluation = "LOCAL_RECEIPT_REPLAY", RemoteStorageObserved = false, Health = health }));
                else Console.WriteLine(JsonSerializer.Serialize(health));
                return health.Status is "HEALTHY" or "MAINTENANCE" ? 0 : 1;
            }
            return 0;
        }
        catch (Exception error)
        {
            // Do not print SQL/SDK exceptions, connection strings, rows, credentials or stack traces.
            Console.Error.WriteLine(JsonSerializer.Serialize(new { Status = "FAILED", Code = error is BackupFailure failure ? failure.Code : error is OperationCanceledException ? "DEADLINE_EXCEEDED" : "OPERATION_FAILED" }));
            return 1;
        }
    }
}
