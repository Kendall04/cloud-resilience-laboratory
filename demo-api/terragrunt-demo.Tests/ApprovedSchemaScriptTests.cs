using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using terragrunt_demo.Data;

namespace terragrunt_demo.Tests;

public class ApprovedSchemaScriptTests
{
    // A new SQL host applies this file to its empty database. A migration change must update it deliberately.
    [Fact]
    public void InitialSqlHostSchemaIsTheIdempotentScriptOfEveryMigration()
    {
        using var context = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlServer("Server=127.0.0.1,1;Database=offline;User Id=unused;Password=unused;Connect Timeout=1")
            .Options);
        var script = context.GetService<IMigrator>().GenerateScript(options: MigrationsSqlGenerationOptions.Idempotent);
        var approved = File.ReadAllText(Path.Combine(FindRepositoryRoot(), "operations", "sql-backup", "demodb-schema.sql"));
        Assert.Equal(Normalize(script), Normalize(approved));
    }

    private static string Normalize(string value) => value.Replace("\r\n", "\n").TrimEnd('\n') + "\n";

    private static string FindRepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
            if (File.Exists(Path.Combine(directory.FullName, "operations", "sql-backup", "demodb-schema.sql")))
                return directory.FullName;
        throw new InvalidOperationException("The approved SQL schema test requires the repository checkout.");
    }
}
