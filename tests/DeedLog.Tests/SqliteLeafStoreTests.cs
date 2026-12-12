using DeedLog.Api.Storage;
using DeedLog.Core;
using Microsoft.Data.Sqlite;

namespace DeedLog.Tests;

public sealed class SqliteLeafStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "deedlog-store-" + Guid.NewGuid().ToString("N"));
    private readonly string _dbPath;
    private readonly SqliteLeafStore _store;

    public SqliteLeafStoreTests()
    {
        _dbPath = Path.Combine(_dir, "nested", "deedlog.db");
        _store = new SqliteLeafStore(_dbPath);
    }

    [Fact]
    public async Task Initialize_append_and_load_round_trip_leaves()
    {
        await _store.InitializeAsync();
        Assert.Empty(await _store.LoadAllAsync());

        var first = Leaf(0, "doc-0", 1_764_581_400_000, new() { ["kind"] = "deed" });
        var second = Leaf(1, "doc-1", 1_764_581_400_000, new() { ["kind"] = "kyc", ["note"] = "জমির দলিল" });
        var third = Leaf(2, "doc-2", 1_764_581_401_000, []);

        await _store.AppendAsync([first, second]);
        await _store.AppendAsync([third]);

        var loaded = await _store.LoadAllAsync();
        Assert.Equal(3, loaded.Count);
        for (var i = 0; i < loaded.Count; i++)
        {
            var expected = new[] { first, second, third }[i];
            Assert.Equal(expected.Index, loaded[i].Index);
            Assert.Equal(expected.Entry.DocumentHash, loaded[i].Entry.DocumentHash);
            Assert.Equal(expected.Entry.SubmittedAt, loaded[i].Entry.SubmittedAt);
            Assert.Equal(expected.Entry.Metadata, loaded[i].Entry.Metadata);
            Assert.Equal(expected.LeafHash, loaded[i].LeafHash);
        }
    }

    [Fact]
    public async Task LoadAll_rejects_a_gap_in_leaf_indices()
    {
        await _store.InitializeAsync();
        await _store.AppendAsync([Leaf(0, "doc-0", 100, [])]);
        await _store.AppendAsync([Leaf(2, "doc-2", 200, [])]);

        var error = await Assert.ThrowsAsync<InvalidDataException>(() => _store.LoadAllAsync());
        Assert.Contains("jumps from index 0 to 2", error.Message);
    }

    [Fact]
    public async Task Append_rolls_back_the_whole_batch_on_duplicate_index()
    {
        await _store.InitializeAsync();
        var original = Leaf(0, "doc-0", 100, new() { ["kind"] = "deed" });
        await _store.AppendAsync([original]);

        var batchWithDuplicate = new[]
        {
            Leaf(1, "doc-1", 200, []),
            Leaf(0, "duplicate", 200, []),
        };

        await Assert.ThrowsAsync<SqliteException>(() => _store.AppendAsync(batchWithDuplicate));

        var loaded = await _store.LoadAllAsync();
        Assert.Single(loaded);
        Assert.Equal(original.LeafHash, loaded[0].LeafHash);
    }

    [Fact]
    public async Task LoadAll_orders_leaves_by_index_even_when_inserted_out_of_order()
    {
        await _store.InitializeAsync();
        var second = Leaf(1, "doc-1", 200, new() { ["order"] = "second" });
        var first = Leaf(0, "doc-0", 100, new() { ["order"] = "first" });
        await _store.AppendAsync([second]);
        await _store.AppendAsync([first]);

        var loaded = await _store.LoadAllAsync();

        Assert.Equal([0L, 1L], loaded.Select(l => l.Index));
        Assert.Equal(first.LeafHash, loaded[0].LeafHash);
        Assert.Equal(second.LeafHash, loaded[1].LeafHash);
    }

    [Fact]
    public async Task Initialize_twice_is_idempotent_and_intra_batch_duplicate_rolls_back()
    {
        await _store.InitializeAsync();
        var first = Leaf(0, "doc-0", 100, []);
        await _store.AppendAsync([first]);

        await _store.InitializeAsync();
        Assert.Single(await _store.LoadAllAsync());

        var duplicateInSameBatch = new[]
        {
            Leaf(1, "doc-1", 200, []),
            Leaf(1, "doc-1-dup", 200, []),
        };
        await Assert.ThrowsAsync<SqliteException>(() => _store.AppendAsync(duplicateInSameBatch));

        var loaded = await _store.LoadAllAsync();
        Assert.Single(loaded);
        Assert.Equal(first.LeafHash, loaded[0].LeafHash);
    }

    private static StoredLeaf Leaf(long index, string content, long submittedAt, Dictionary<string, string> metadata)
    {
        var entry = new LogEntry
        {
            DocumentHash = TestTrees.HashOf(content),
            SubmittedAt = submittedAt,
            Metadata = metadata,
        };
        return new StoredLeaf(index, entry, entry.LeafHash());
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }
}
