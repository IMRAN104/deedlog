using System.Net;
using System.Net.Http.Json;
using System.Runtime.Versioning;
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
        Assert.Equal(0, json.RootElement.GetProperty("leafIndex").GetInt64());
        Assert.Equal(head.TreeSize, json.RootElement.GetProperty("treeSize").GetInt64());
        Assert.Equal(Hex.Encode(first.Entry.LeafHash()), json.RootElement.GetProperty("leafHash").GetString());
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
    [InlineData("null")]
    [InlineData("")]
    [InlineData("{bad")]
    public async Task Bad_submissions_are_refused(string body)
    {
        await using var app = StartApi();
        var response = await app.CreateClient().PostAsync("/entries", new StringContent(body, Encoding.UTF8, "application/json"));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest);
    }

    [Theory]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("text/vnd.deedlog+json")]
    [InlineData(null)]
    public async Task Non_json_content_types_return_415_and_leave_tree_unchanged(string? mediaType)
    {
        await using var app = StartApi();
        var http = app.CreateClient();
        var payload = JsonSerializer.Serialize(new { documentHash = Hex.Encode(TestTrees.HashOf("cross-origin")) });
        using var content = new ByteArrayContent(Encoding.UTF8.GetBytes(payload));
        if (mediaType is not null)
        {
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(mediaType);
        }

        var response = await http.PostAsync("/entries", content);

        await AssertProblemAsync(response, HttpStatusCode.UnsupportedMediaType);
        var head = (await http.GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!;
        Assert.Equal(0, head.TreeSize);
    }

    [Theory]
    [InlineData("application/json")]
    [InlineData("application/vnd.deedlog+json")]
    public async Task Json_and_plus_json_content_types_are_accepted(string mediaType)
    {
        await using var app = StartApi();
        var http = app.CreateClient();
        var payload = JsonSerializer.Serialize(new { documentHash = Hex.Encode(TestTrees.HashOf(mediaType)) });
        using var content = new StringContent(payload, Encoding.UTF8, mediaType);

        var response = await http.PostAsync("/entries", content);

        response.EnsureSuccessStatusCode();
        var receipt = (await response.Content.ReadFromJsonAsync<Receipt>(DeedLogJson.Options))!;
        Assert.Equal(0, receipt.LeafIndex);
    }

    [Fact]
    public async Task Oversize_submission_returns_413_problem()
    {
        await using var app = StartApi();
        var http = app.CreateClient();
        var oversized = JsonSerializer.Serialize(new
        {
            documentHash = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
            metadata = new Dictionary<string, string> { ["pad"] = new('a', 260 * 1024) },
        });

        var withLength = await http.PostAsync("/entries", new StringContent(oversized, Encoding.UTF8, "application/json"));
        await AssertProblemAsync(withLength, HttpStatusCode.RequestEntityTooLarge);

        using var stream = new NonSeekableReadStream(Encoding.UTF8.GetBytes(oversized));
        using var streamedContent = new StreamContent(stream);
        streamedContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        using var chunkedRequest = new HttpRequestMessage(HttpMethod.Post, "/entries") { Content = streamedContent };
        chunkedRequest.Headers.TransferEncodingChunked = true;
        var chunked = await http.SendAsync(chunkedRequest);
        await AssertProblemAsync(chunked, HttpStatusCode.RequestEntityTooLarge);
    }

    [Fact]
    public async Task Oversize_chunked_submission_over_kestrel_returns_413_problem()
    {
        await using var app = StartApi(environment: "Production");
        app.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        app.StartServer();
        using var handler = new SocketsHttpHandler { UseProxy = false };
        using var http = new HttpClient(handler) { BaseAddress = app.ClientOptions.BaseAddress };
        var oversized = JsonSerializer.Serialize(new
        {
            documentHash = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
            metadata = new Dictionary<string, string> { ["pad"] = new('a', 260 * 1024) },
        });

        using var stream = new NonSeekableReadStream(Encoding.UTF8.GetBytes(oversized));
        using var streamedContent = new StreamContent(stream);
        streamedContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        using var chunkedRequest = new HttpRequestMessage(HttpMethod.Post, "/entries") { Content = streamedContent };
        chunkedRequest.Headers.TransferEncodingChunked = true;

        var response = await http.SendAsync(chunkedRequest);
        await AssertProblemAsync(response, HttpStatusCode.RequestEntityTooLarge);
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
        await AssertProblemAsync(response, HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Proof_endpoints_default_to_current_tree_size_and_handle_empty_tree()
    {
        await using var app = StartApi();
        var http = app.CreateClient();
        var key = await PublicKey(http);

        var emptyHead = (await http.GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!;
        Assert.Equal(0, emptyHead.TreeSize);
        Assert.Equal(MerkleHash.Empty(), emptyHead.RootHash);
        Assert.True(emptyHead.HasValidSignature(key));

        var emptyConsistency = (await http.GetFromJsonAsync<ConsistencyProof>("/proof/consistency?from=0", DeedLogJson.Options))!;
        Assert.Equal(0, emptyConsistency.From);
        Assert.Equal(0, emptyConsistency.To);
        Assert.Empty(emptyConsistency.Proof);

        await AssertProblemAsync(await http.GetAsync("/proof/inclusion?index=0"), HttpStatusCode.BadRequest);

        var submitted = new List<Receipt>();
        for (var i = 0; i < 5; i++)
        {
            submitted.Add(await Submit(http, $"doc {i}"));
        }

        var head = (await http.GetFromJsonAsync<SignedTreeHead>("/sth", DeedLogJson.Options))!;
        Assert.Equal(5, head.TreeSize);

        using var inclusion = JsonDocument.Parse(await http.GetStringAsync("/proof/inclusion?index=2"));
        Assert.Equal(2, inclusion.RootElement.GetProperty("leafIndex").GetInt64());
        Assert.Equal(5, inclusion.RootElement.GetProperty("treeSize").GetInt64());
        var inclusionPath = inclusion.RootElement.GetProperty("proof").EnumerateArray().Select(p => Hex.Decode(p.GetString()!)).ToList();
        Assert.True(ProofVerifier.VerifyInclusion(2, 5, submitted[2].Entry.LeafHash(), inclusionPath, head.RootHash));

        var consistency = (await http.GetFromJsonAsync<ConsistencyProof>("/proof/consistency?from=2", DeedLogJson.Options))!;
        Assert.Equal(2, consistency.From);
        Assert.Equal(5, consistency.To);
        var check = LogChecks.VerifyExtension(submitted[1].TreeHead, head, consistency, key);
        Assert.True(check.Ok, check.Message);
    }

    [Fact]
    public async Task Startup_fails_fast_when_store_load_fails()
    {
        var store = new InMemoryLeafStore { FailLoad = true };
        await using var app = StartApi(store);

        await Assert.ThrowsAsync<IOException>(() => app.CreateClient().GetAsync("/sth"));
    }

    [Fact]
    public async Task Storage_failure_returns_503_problem_and_recovers_on_next_submission()
    {
        var store = new InMemoryLeafStore { FailNext = true };
        await using var app = StartApi(store);
        var http = app.CreateClient();

        var hash = Hex.Encode(TestTrees.HashOf("failed doc"));
        var failed = await http.PostAsJsonAsync("/entries", new { documentHash = hash });

        await AssertProblemAsync(failed, HttpStatusCode.ServiceUnavailable);

        var receipt = await Submit(http, "recovered doc");
        Assert.Equal(0, receipt.LeafIndex);
    }

    [Fact]
    public async Task Tree_failure_after_commit_returns_500_not_503()
    {
        var store = new InMemoryLeafStore();
        await using var app = StartApi(store);
        var http = app.CreateClient();
        store.OnAfterAppend = () => app.Services.GetRequiredService<TreeHeadSigner>().Dispose();

        var hash = Hex.Encode(TestTrees.HashOf("stored but not confirmed"));
        var response = await http.PostAsJsonAsync("/entries", new { documentHash = hash });

        // 503 means nothing was written. This entry was, so the reply must say something else.
        await AssertProblemAsync(response, HttpStatusCode.InternalServerError);
        Assert.Single(store.Rows);
    }

    private static async Task AssertProblemAsync(HttpResponseMessage response, HttpStatusCode expectedStatus)
    {
        Assert.Equal(expectedStatus, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal((int)expectedStatus, problem.RootElement.GetProperty("status").GetInt32());
        Assert.False(string.IsNullOrWhiteSpace(problem.RootElement.GetProperty("detail").GetString()));
    }

    private WebApplicationFactory<Program> StartApi(ILeafStore? store = null, string? environment = null) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            if (environment is not null)
            {
                b.UseEnvironment(environment);
            }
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
        var hash = Hex.Encode(TestTrees.HashOf(document));
        var response = await http.PostAsJsonAsync("/entries", new { documentHash = hash, metadata = new { name = document } });
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<Receipt>(DeedLogJson.Options))!;
    }

    private static async Task<byte[]> PublicKey(HttpClient http)
    {
        using var json = JsonDocument.Parse(await http.GetStringAsync("/public-key"));
        Assert.Equal(TreeHeadSigner.AlgorithmName, json.RootElement.GetProperty("algorithm").GetString());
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

    private sealed class NonSeekableReadStream(byte[] data) : Stream
    {
        private readonly MemoryStream _inner = new(data);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }
            base.Dispose(disposing);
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
