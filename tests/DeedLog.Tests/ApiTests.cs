using System.Net;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeedLog.Api.Storage;
using DeedLog.Core;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DeedLog.Tests;

public sealed class ApiTests : IDisposable
{
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "deedlog-tests-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task Parallel_submissions_get_gap_free_indices_and_valid_receipts()
    {
        await using var app = StartApi();
        var http = app.CreateClient();
        var key = await PublicKey(http);

        const int count = 300;
        var receipts = await Task.WhenAll(Enumerable.Range(0, count).Select(i => Submit(http, $"document {i}")));

        Assert.Equal(Enumerable.Range(0, count).Select(i => (long)i), receipts.Select(r => r.LeafIndex).Order());
        Assert.All(receipts, r =>
        {
            var check = LogChecks.VerifyReceipt(r, key);
            Assert.True(check.Ok, $"leaf {r.LeafIndex}: {check.Message}");
        });

        var head = await http.GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options);
        Assert.Equal(count, head!.TreeSize);

        // Every receipt's tree head has to be an ancestor of the final one.
        foreach (var size in receipts.Select(r => r.TreeHead.TreeSize).Distinct())
        {
            var old = receipts.First(r => r.TreeHead.TreeSize == size).TreeHead;
            var proof = await http.GetFromJsonAsync<ConsistencyProof>(
                $"/proof/consistency?from={size}&to={count}", DeedLogJson.Options);
            var extension = LogChecks.VerifyExtension(old, head, proof, key);
            Assert.True(extension.Ok, $"consistency {size} -> {count}: {extension.Message}");
        }
    }

    [Fact]
    public async Task Inclusion_endpoint_proves_against_the_current_tree_head()
    {
        await using var app = StartApi();
        var http = app.CreateClient();
        var first = await Submit(http, "kyc file");
        for (var i = 0; i < 9; i++)
        {
            await Submit(http, $"filler {i}");
        }

        var head = (await http.GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!;
        using var json = JsonDocument.Parse(await http.GetStringAsync($"/proof/inclusion?index=0&size={head.TreeSize}"));
        var proof = json.RootElement.GetProperty("proof").EnumerateArray().Select(p => Hex.Decode(p.GetString()!)).ToList();

        Assert.True(ProofVerifier.VerifyInclusion(0, head.TreeSize, first.Entry.LeafHash(), proof, head.RootHash));
    }

    [Fact]
    public async Task Tree_is_rebuilt_from_storage_after_a_restart()
    {
        byte[] rootBefore;
        await using (var app = StartApi())
        {
            var http = app.CreateClient();
            for (var i = 0; i < 5; i++)
            {
                await Submit(http, $"contract v{i}");
            }
            rootBefore = (await http.GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!.RootHash;
        }

        await using var restarted = StartApi();
        var after = (await restarted.CreateClient().GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!;

        Assert.Equal(5, after.TreeSize);
        Assert.Equal(rootBefore, after.RootHash);
    }

    [UnixOnlyFact]
    [UnsupportedOSPlatform("windows")]
    public async Task Signing_key_file_is_only_readable_by_its_owner()
    {
        await using var app = StartApi();
        await app.CreateClient().GetStringAsync("/sth");

        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite,
            File.GetUnixFileMode(Path.Combine(_dataDir, "log.key")));
    }

    [Theory]
    [InlineData("document_hash = '0000000000000000000000000000000000000000000000000000000000000000'")]
    [InlineData("submitted_at = submitted_at + 1")]
    [InlineData("metadata = '{\"name\":\"other\"}'")]
    public async Task Editing_an_entry_column_changes_the_rebuilt_root(string edit)
    {
        byte[] rootBefore;
        await using (var app = StartApi())
        {
            var http = app.CreateClient();
            for (var i = 0; i < 3; i++)
            {
                await Submit(http, $"deed v{i}");
            }
            rootBefore = (await http.GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!.RootHash;
        }

        await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(_dataDir, "deedlog.db")}"))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = $"UPDATE leaves SET {edit} WHERE leaf_index = 1";
            Assert.Equal(1, await command.ExecuteNonQueryAsync());
        }

        await using var restarted = StartApi();
        var after = (await restarted.CreateClient().GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!;

        Assert.Equal(3, after.TreeSize);
        Assert.NotEqual(rootBefore, after.RootHash);
    }

    [Theory]
    [InlineData("""{"documentHash":"abc"}""")]
    [InlineData("""{"documentHash":"zz00000000000000000000000000000000000000000000000000000000000000"}""")]
    [InlineData("""{"metadata":{"kind":"deed"}}""")]
    [InlineData("""{"documentHash":"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03","metadata":{"":"x"}}""")]
    public async Task Bad_submissions_are_refused(string body)
    {
        await using var app = StartApi();
        var response = await app.CreateClient().PostAsync("/entries", new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.False(string.IsNullOrWhiteSpace(json.RootElement.GetProperty("error").GetString()));
    }

    [Theory]
    [InlineData("/proof/inclusion?index=1&size=1")]
    [InlineData("/proof/inclusion?index=0&size=2")]
    [InlineData("/proof/inclusion?index=-1")]
    [InlineData("/proof/consistency?from=2&to=1")]
    [InlineData("/proof/consistency?from=0&to=5")]
    public async Task Proof_requests_outside_the_tree_are_refused(string url)
    {
        await using var app = StartApi();
        var http = app.CreateClient();
        await Submit(http, "only one");

        var response = await http.GetAsync(url);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.False(string.IsNullOrWhiteSpace(json.RootElement.GetProperty("error").GetString()));
    }

    [Fact]
    public async Task Storage_failure_returns_503_problem_and_recovers_on_next_submission()
    {
        var store = new FlakyStore { FailNext = true };
        await using var app = StartApi(store);
        var http = app.CreateClient();

        var hash = Hex.Encode(SHA256.HashData(Encoding.UTF8.GetBytes("failed doc")));
        var failed = await http.PostAsJsonAsync("/entries", new { documentHash = hash });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, failed.StatusCode);
        Assert.Equal("application/problem+json", failed.Content.Headers.ContentType?.MediaType);
        using var problem = JsonDocument.Parse(await failed.Content.ReadAsStringAsync());
        Assert.Equal(503, problem.RootElement.GetProperty("status").GetInt32());
        Assert.False(string.IsNullOrWhiteSpace(problem.RootElement.GetProperty("detail").GetString()));

        var receipt = await Submit(http, "recovered doc");
        Assert.Equal(0, receipt.LeafIndex);
    }

    private WebApplicationFactory<Program> StartApi(ILeafStore? store = null) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("DeedLog:DatabasePath", Path.Combine(_dataDir, "deedlog.db"));
            b.UseSetting("DeedLog:KeyPath", Path.Combine(_dataDir, "log.key"));
            if (store is not null)
            {
                b.ConfigureServices(services =>
                {
                    services.RemoveAll<ILeafStore>();
                    services.AddSingleton(store);
                });
            }
        });

    private static async Task<Receipt> Submit(HttpClient http, string document)
    {
        var hash = Hex.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(document)));
        var response = await http.PostAsJsonAsync("/entries", new { documentHash = hash, metadata = new { name = document } });
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<Receipt>(DeedLogJson.Options))!;
    }

    private static async Task<byte[]> PublicKey(HttpClient http)
    {
        using var json = JsonDocument.Parse(await http.GetStringAsync("/public-key"));
        return Convert.FromBase64String(json.RootElement.GetProperty("publicKey").GetString()!);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private sealed class FlakyStore : ILeafStore
    {
        private readonly List<StoredLeaf> _rows = [];

        public bool FailNext { get; set; }

        public Task InitializeAsync(CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<StoredLeaf>> LoadAllAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<StoredLeaf>>(_rows.ToList());

        public Task AppendAsync(IReadOnlyList<StoredLeaf> leaves, CancellationToken ct = default)
        {
            if (FailNext)
            {
                FailNext = false;
                throw new IOException("simulated disk failure");
            }
            _rows.AddRange(leaves);
            return Task.CompletedTask;
        }
    }
}

internal sealed class UnixOnlyFactAttribute : FactAttribute
{
    public UnixOnlyFactAttribute()
    {
        if (OperatingSystem.IsWindows())
        {
            Skip = "Unix file mode permissions are not supported on Windows.";
        }
    }
}
