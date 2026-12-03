using SqlBackup;
using Xunit;

namespace SqlBackupTests;

public sealed class SqlFileLayoutTests : IDisposable
{
    private readonly string data = Directory.CreateTempSubdirectory().FullName;

    [Fact]
    public void RestoreMapsAllSupportedFilesToDataDirectory()
    {
        var files = new SqlDatabaseFile[] { new(1, "D", "old primary", 1), new(2, "L", "old log", 1),
            new(3, "D", "old secondary", 1), new(4, "L", "second log", 1) };
        var layout = new SqlFileLayout(data, _ => Task.CompletedTask);
        Assert.Equal(new[] {"demodb.mdf", "demodb_log.ldf", "demodb_data_3.ndf", "demodb_log_4.ldf"}
            .Select(file => Path.Combine(data, file)), layout.Paths("demodb", files));
        Assert.Throws<BackupFailure>(() => layout.Paths("demodb", [files[0], files[2]]));
        Assert.Throws<BackupFailure>(() => layout.Paths("demodb", [.. files, new(5, "S", "unsupported file", 1)]));
    }

    [Fact]
    public void AttachRequiresPrimaryAndExistingLogAndRefusesForeignFiles()
    {
        var layout = new SqlFileLayout(data, _ => Task.CompletedTask);
        string Add(string name) { var file = Path.Combine(data, name); File.WriteAllText(file, "fixture"); return file; }
        var primary = Add("demodb.mdf");
        Assert.Throws<BackupFailure>(() => layout.AttachmentFiles("demodb"));
        var log = Add("demodb_log.ldf");
        Assert.Equal(new[] {primary, log}, layout.AttachmentFiles("demodb"));
        Assert.Throws<BackupFailure>(() => layout.RequireAbsent([log]));
        Add("wrong.mdf");
        Assert.Throws<BackupFailure>(() => layout.AttachmentFiles("demodb"));
    }

    [Fact]
    public async Task DirectoryOnRootDoesNotBypassStorageGuard()
    {
        var layout = new SqlFileLayout(data, _ => throw new BackupFailure("SQL_DATA_MOUNT_REQUIRED"));
        var error = await Assert.ThrowsAsync<BackupFailure>(() => layout.Verify(CancellationToken.None));
        Assert.Equal("SQL_DATA_MOUNT_REQUIRED", error.Code);
    }

    public void Dispose() => Directory.Delete(data, recursive: true);
}
