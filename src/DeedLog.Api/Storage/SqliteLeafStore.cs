using System.Text.Json;
using DeedLog.Core;
using Microsoft.Data.Sqlite;

namespace DeedLog.Api.Storage;

public sealed record StoredLeaf(long Index, LogEntry Entry, byte[] LeafHash);

public interface ILeafStore
{
    Task InitializeAsync(CancellationToken ct = default);

    Task<IReadOnlyList<StoredLeaf>> LoadAllAsync(CancellationToken ct = default);

    /// <summary>Writes a batch in one transaction. Either every leaf lands or none do.</summary>
    Task AppendAsync(IReadOnlyList<StoredLeaf> leaves, CancellationToken ct = default);
}

// One table, hashes and metadata only. Hashes are stored as hex text so the database can be read
// (and, for the demo, tampered with) from the sqlite3 shell.
public sealed class SqliteLeafStore(string databasePath) : ILeafStore
{
    private readonly string _connectionString = new SqliteConnectionStringBuilder
    {
        DataSource = databasePath,
        Pooling = true,
    }.ToString();

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(databasePath));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await using var connection = await OpenAsync(ct);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS leaves (
                leaf_index    INTEGER PRIMARY KEY,
                document_hash TEXT    NOT NULL,
                submitted_at  INTEGER NOT NULL,
                metadata      TEXT    NOT NULL,
                leaf_hash     TEXT    NOT NULL
            );
            """;
        await command.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<StoredLeaf>> LoadAllAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT leaf_index, document_hash, submitted_at, metadata, leaf_hash
            FROM leaves
            ORDER BY leaf_index
            """;

        var leaves = new List<StoredLeaf>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var index = reader.GetInt64(0);
            if (index != leaves.Count)
            {
                throw new InvalidDataException($"leaves table jumps from index {leaves.Count - 1} to {index}");
            }

            var entry = new LogEntry
            {
                DocumentHash = Hex.Decode(reader.GetString(1)),
                SubmittedAt = reader.GetInt64(2),
                Metadata = JsonSerializer.Deserialize<Dictionary<string, string>>(reader.GetString(3)) ?? [],
            };
            leaves.Add(new StoredLeaf(index, entry, Hex.Decode(reader.GetString(4))));
        }
        return leaves;
    }

    public async Task AppendAsync(IReadOnlyList<StoredLeaf> leaves, CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct);

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO leaves (leaf_index, document_hash, submitted_at, metadata, leaf_hash)
            VALUES ($index, $documentHash, $submittedAt, $metadata, $leafHash)
            """;
        var index = command.Parameters.Add("$index", SqliteType.Integer);
        var documentHash = command.Parameters.Add("$documentHash", SqliteType.Text);
        var submittedAt = command.Parameters.Add("$submittedAt", SqliteType.Integer);
        var metadata = command.Parameters.Add("$metadata", SqliteType.Text);
        var leafHash = command.Parameters.Add("$leafHash", SqliteType.Text);

        foreach (var leaf in leaves)
        {
            index.Value = leaf.Index;
            documentHash.Value = Hex.Encode(leaf.Entry.DocumentHash);
            submittedAt.Value = leaf.Entry.SubmittedAt;
            metadata.Value = JsonSerializer.Serialize(leaf.Entry.Metadata);
            leafHash.Value = Hex.Encode(leaf.LeafHash);
            await command.ExecuteNonQueryAsync(ct);
        }

        await transaction.CommitAsync(ct);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken ct)
    {
        var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(ct);
        return connection;
    }
}
