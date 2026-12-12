extern alias cli;

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DeedLog.Core;

namespace DeedLog.Tests;

// Runs the real deedlog binary, so exit codes and unhandled exceptions are seen the way cron sees them.
public sealed class CliTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "deedlog-cli-" + Guid.NewGuid().ToString("N"));
    private readonly TreeHeadSigner _signer = TreeHeadSigner.Generate();
    private readonly List<byte[]> _leaves = TestTrees.RandomLeaves(9, 51);
    private readonly string _keyFile;
    private readonly string _document;
    private readonly string _receipt;

    public CliTests()
    {
        Directory.CreateDirectory(_dir);
        _keyFile = Write("log.pub", JsonSerializer.Serialize(new { algorithm = TreeHeadSigner.AlgorithmName, publicKey = Convert.ToBase64String(_signer.PublicKey) }));
        _document = Write("deed.txt", "Deed of sale, plot 17");

        var entry = new LogEntry
        {
            DocumentHash = TestTrees.HashOf("Deed of sale, plot 17"),
            SubmittedAt = TestTrees.Now.ToUnixTimeMilliseconds(),
            Metadata = new Dictionary<string, string> { ["kind"] = "deed" },
        };
        _leaves[4] = entry.LeafHash();
        var tree = TestTrees.Build(_leaves);
        _receipt = Write("receipt.json", JsonSerializer.Serialize(new Receipt
        {
            LeafIndex = 4,
            Entry = entry,
            InclusionProof = tree.InclusionProof(4, tree.Size),
            TreeHead = _signer.Sign(tree.Size, tree.RootHash(), TestTrees.Now),
        }, DeedLogJson.Options));
    }

    [Fact]
    public void Verify_passes_for_a_good_receipt_and_the_matching_document()
    {
        Assert.Equal(0, Run("verify", _receipt, "--key", _keyFile).Exit);
        var withDocument = Run("verify", _receipt, "--key", _keyFile, "--document", _document);
        Assert.Equal(0, withDocument.Exit);
        Assert.StartsWith("OK: ", withDocument.Out);
    }

    [Fact]
    public void Verify_fails_for_an_edited_document()
    {
        var edited = Write("edited.txt", "Deed of sale, plot 18");

        var result = Run("verify", _receipt, "--key", _keyFile, "--document", edited);

        Assert.Equal(1, result.Exit);
        Assert.StartsWith("FAIL: ", result.Out);
    }

    [Theory]
    [InlineData("verify", "{receipt}", "--key", "{key}", "--doc", "{document}")]
    [InlineData("verify", "{receipt}", "--key")]
    [InlineData("verify", "{receipt}", "--key", "--document", "{document}")]
    [InlineData("verify", "{receipt}", "extra", "--key", "{key}")]
    [InlineData("verify", "{receipt}", "-k", "{key}")]
    [InlineData("verify", "{receipt}")]
    [InlineData("verify", "{receipt}", "--key", "{key}", "--key", "{key}")]
    [InlineData("verify", "{receipt}", "--key", "{key}", "--document", "missing.txt")]
    [InlineData("verify", "missing.json", "--key", "{key}")]
    [InlineData("hash")]
    [InlineData("hash", "")]
    [InlineData("follow", "--log", "not a url", "--key", "{key}", "--state", "s.json")]
    [InlineData("follow", "--log", "ftp://127.0.0.1:5080", "--key", "{key}", "--state", "s.json")]
    [InlineData("frobnicate")]
    [InlineData()]
    public void Bad_usage_exits_with_2(params string[] args)
    {
        var result = Run(args.Select(Fill).ToArray());

        Assert.Equal(2, result.Exit);
        Assert.DoesNotContain("Unhandled exception", result.Err);
    }

    [Theory]
    [InlineData("verify", "--help")]
    [InlineData("follow", "-h")]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("help")]
    public void Help_exits_with_0(params string[] args)
    {
        var result = Run(args);

        Assert.Equal(0, result.Exit);
        Assert.Contains("usage:", result.Out);
        Assert.Contains("deedlog verify", result.Out);
    }

    [Theory]
    [InlineData("treeHead", null, 1)]
    [InlineData("entry", null, 1)]
    [InlineData("inclusionProof", null, 1)]
    [InlineData("treeHead.rootHash", 123, 2)]
    [InlineData("entry.metadata.kind", null, 1)]
    [InlineData("treeHead.timestamp", long.MaxValue, 1)]
    public void Malformed_receipts_fail_without_crashing(string path, object? value, int exit)
    {
        var json = JsonNode.Parse(File.ReadAllText(_receipt))!.AsObject();
        var parts = path.Split('.');
        var parent = parts[..^1].Aggregate(json, (node, name) => node[name]!.AsObject());
        parent[parts[^1]] = value is null ? null : JsonValue.Create(Convert.ToInt64(value));
        var broken = Write("broken.json", json.ToJsonString());

        var result = Run("verify", broken, "--key", _keyFile);

        Assert.Equal(exit, result.Exit);
        Assert.DoesNotContain("Unhandled exception", result.Err);
    }

    [Fact]
    public void No_args_writes_usage_to_stderr_and_exits_with_2()
    {
        var result = Run();

        Assert.Equal(2, result.Exit);
        Assert.Equal("", result.Out);
        Assert.Contains("usage:", result.Err);
        Assert.DoesNotContain("Unhandled exception", result.Err);
    }

    [Fact]
    public void Public_key_must_be_a_string()
    {
        var key = Write("bad.pub", """{"publicKey": 123}""");

        Assert.Equal(2, Run("verify", _receipt, "--key", key).Exit);
    }

    [Theory]
    [InlineData("RSA")]
    [InlineData("ed25519")]
    public void Public_key_rejects_unsupported_algorithm(string algorithm)
    {
        var key = Write("bad-alg.pub", JsonSerializer.Serialize(new { algorithm, publicKey = Convert.ToBase64String(_signer.PublicKey) }));

        var result = Run("verify", _receipt, "--key", key);
        Assert.Equal(2, result.Exit);
        Assert.DoesNotContain("Unhandled exception", result.Err);
    }

    [Fact]
    public void Public_key_rejects_non_string_algorithm()
    {
        var key = Write("bad-alg-type.pub", $$"""{"algorithm": 123, "publicKey": "{{Convert.ToBase64String(_signer.PublicKey)}}"}""");

        var result = Run("verify", _receipt, "--key", key);
        Assert.Equal(2, result.Exit);
        Assert.DoesNotContain("Unhandled exception", result.Err);
    }

    [Fact]
    public void Public_key_formats_and_empty_receipt_are_validated()
    {
        var plainKey = Write("plain.pub", Convert.ToBase64String(_signer.PublicKey) + "\n");
        Assert.Equal(0, Run("verify", _receipt, "--key", plainKey).Exit);

        var shortKey = Write("short.pub", Convert.ToBase64String(new byte[16]));
        Assert.Equal(2, Run("verify", _receipt, "--key", shortKey).Exit);

        var missingProp = Write("missing-prop.pub", "{}");
        Assert.Equal(2, Run("verify", _receipt, "--key", missingProp).Exit);

        var nullReceipt = Write("null-receipt.json", "null");
        Assert.Equal(2, Run("verify", nullReceipt, "--key", _keyFile).Exit);
    }

    [Fact]
    public void Hash_prints_the_sha256_of_the_file()
    {
        var result = Run("hash", _document);

        Assert.Equal(0, result.Exit);
        Assert.Equal(Hex.Encode(TestTrees.HashOf("Deed of sale, plot 17")), result.Out.Trim());
    }

    [Fact]
    public void Check_consistency_passes_for_an_extension_and_fails_for_a_rewrite()
    {
        var tree = TestTrees.Build(_leaves);
        var old = Write("old.json", Json(_signer.Sign(5, tree.RootHash(5), TestTrees.Now)));
        var current = Write("new.json", Json(_signer.Sign(9, tree.RootHash(9), TestTrees.Now)));
        var proof = Write("proof.json", Json(new ConsistencyProof { From = 5, To = 9, Proof = tree.ConsistencyProof(5, 9) }));
        Assert.Equal(0, Run("check-consistency", old, current, proof, "--key", _keyFile).Exit);

        var rewritten = _leaves.ToList();
        rewritten[1] = TestTrees.Flip(rewritten[1]);
        var forged = TestTrees.Build(rewritten);
        current = Write("new.json", Json(_signer.Sign(9, forged.RootHash(), TestTrees.Now)));
        proof = Write("proof.json", Json(new ConsistencyProof { From = 5, To = 9, Proof = forged.ConsistencyProof(5, 9) }));
        Assert.Equal(1, Run("check-consistency", old, current, proof, "--key", _keyFile).Exit);
    }

    [Fact]
    public void Follow_moves_forward_only_to_consistent_tree_heads()
    {
        var state = Path.Combine(_dir, "client", "state.json");
        var honest = TestTrees.Build(_leaves);
        using var server = new StubLog();

        server.Serve(honest, 5, _signer);
        Assert.Equal(0, Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state).Exit);
        Assert.Equal(5, ReadHead(state).TreeSize);

        server.Serve(honest, 9, _signer);
        Assert.Equal(0, Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state).Exit);
        Assert.Equal(9, ReadHead(state).TreeSize);
        Assert.Equal(0, Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state).Exit);

        var rewritten = _leaves.Append(MerkleHash.Leaf([7])).ToList();
        rewritten[2] = TestTrees.Flip(rewritten[2]);
        server.Serve(TestTrees.Build(rewritten), 10, _signer);
        Assert.Equal(1, Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state).Exit);

        using var stranger = TreeHeadSigner.Generate();
        server.Serve(honest, 9, stranger);
        Assert.Equal(1, Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state).Exit);

        Assert.Equal(honest.RootHash(), ReadHead(state).RootHash);
    }

    [Fact]
    public void Follow_handles_bad_saved_state_and_log_http_failures()
    {
        var honest = TestTrees.Build(_leaves);
        using var server = new StubLog();
        server.Serve(honest, 5, _signer);

        using var stranger = TreeHeadSigner.Generate();
        var badSigState = Write("bad-sig-state.json", Json(stranger.Sign(5, honest.RootHash(5), TestTrees.Now)));
        var badSig = Run("follow", "--log", server.Url, "--key", _keyFile, "--state", badSigState);
        Assert.Equal(1, badSig.Exit);
        Assert.StartsWith("FAIL: ", badSig.Out);

        var corruptState = Write("corrupt-state.json", "{not json");
        var corrupt = Run("follow", "--log", server.Url, "--key", _keyFile, "--state", corruptState);
        Assert.Equal(2, corrupt.Exit);
        Assert.DoesNotContain("Unhandled exception", corrupt.Err);

        var state = Path.Combine(_dir, "growing-state.json");
        Assert.Equal(0, Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state).Exit);
        Assert.Equal(5, ReadHead(state).TreeSize);

        server.Serve(honest, 9, _signer, failProof: true);
        var proofFailure = Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state);
        Assert.Equal(2, proofFailure.Exit);
        Assert.DoesNotContain("Unhandled exception", proofFailure.Err);
        Assert.Equal(5, ReadHead(state).TreeSize);

        server.ServeRawSth("null");
        var emptySth = Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state);
        Assert.Equal(2, emptySth.Exit);
        Assert.DoesNotContain("Unhandled exception", emptySth.Err);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{root}")]
    [InlineData("{dir}")]
    [InlineData("subdir/")]
    [InlineData(".")]
    [InlineData("..")]
    public void Follow_rejects_invalid_state_path_before_locking_or_requesting(string stateArg)
    {
        var existingDir = Path.Combine(_dir, "existing-dir");
        Directory.CreateDirectory(existingDir);
        var state = stateArg
            .Replace("{root}", Path.GetPathRoot(_dir)!)
            .Replace("{dir}", existingDir);

        using var stranger = TreeHeadSigner.Generate();
        using var server = new StubLog();
        server.Serve(TestTrees.Build(_leaves), 5, stranger);

        var result = Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state);

        Assert.Equal(2, result.Exit);
        Assert.DoesNotContain("Unhandled exception", result.Err);
        Assert.Equal(0, server.RequestCount);
        Assert.False(File.Exists(Path.Combine(_dir, ".lock")));
        Assert.False(File.Exists(existingDir + ".lock"));
    }

    [Fact]
    public async Task LockAsync_waits_for_holder_and_times_out_when_held()
    {
        var lockPath = Path.Combine(_dir, "direct.lock");

        Task<FileStream> contender;
        using (new FileStream(lockPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            await Assert.ThrowsAsync<IOException>(() => cli::DeedLog.Cli.Files.LockAsync(lockPath, TimeSpan.FromMilliseconds(250)));

            contender = cli::DeedLog.Cli.Files.LockAsync(lockPath, TimeSpan.FromSeconds(5));
            await Task.Delay(TimeSpan.FromMilliseconds(250));
            Assert.False(contender.IsCompleted);
        }

        using var acquired = await contender.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(acquired.CanRead);
    }

    [Fact]
    public async Task Follow_holds_the_state_lock_while_running()
    {
        var state = Path.Combine(_dir, "state.json");
        using var server = new StubLog();
        server.Serve(TestTrees.Build(_leaves), 5, _signer);
        var (arrived, release) = server.PauseNextRequest();

        var run = Task.Run(() => Run("follow", "--log", server.Url, "--key", _keyFile, "--state", state));
        Task<FileStream> contender;
        try
        {
            var first = await Task.WhenAny(arrived, run).WaitAsync(TimeSpan.FromSeconds(15));
            if (first != arrived)
            {
                var early = await run;
                Assert.Fail($"follow exited with {early.Exit} before requesting /sth: {early.Err}");
            }

            Assert.False(File.Exists(state));
            await Assert.ThrowsAsync<IOException>(() =>
                cli::DeedLog.Cli.Files.LockAsync(state + ".lock", TimeSpan.FromMilliseconds(250)));

            contender = cli::DeedLog.Cli.Files.LockAsync(state + ".lock", TimeSpan.FromSeconds(10));
        }
        finally
        {
            release.TrySetResult();
        }

        var result = await run.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(0, result.Exit);
        Assert.Equal(5, ReadHead(state).TreeSize);

        using var acquired = await contender.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(acquired.CanRead);
    }

    private string Fill(string arg) => arg
        .Replace("{receipt}", _receipt)
        .Replace("{key}", _keyFile)
        .Replace("{document}", _document);

    private string Write(string name, string text)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static string Json<T>(T value) => JsonSerializer.Serialize(value, DeedLogJson.Options);

    private static SignedTreeHead ReadHead(string path) => JsonSerializer.Deserialize<SignedTreeHead>(File.ReadAllText(path), DeedLogJson.Options)!;

    private (int Exit, string Out, string Err) Run(params string[] args)
    {
        var host = Environment.ProcessPath is { } p && Path.GetFileNameWithoutExtension(p) == "dotnet"
            ? p
            : Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        var start = new ProcessStartInfo(host)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = _dir,
        };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "deedlog.dll"));
        foreach (var arg in args)
        {
            start.ArgumentList.Add(arg);
        }

        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        var timeout = TimeSpan.FromSeconds(30);
        if (!process.WaitForExit((int)timeout.TotalMilliseconds))
        {
            process.Kill(entireProcessTree: true);
            process.WaitForExit(5000);
            throw new TimeoutException($"deedlog {string.Join(' ', args)} did not exit within {timeout.TotalSeconds:0}s");
        }
        if (!Task.WhenAll(stdout, stderr).Wait(TimeSpan.FromSeconds(5)))
        {
            throw new TimeoutException($"deedlog {string.Join(' ', args)} did not close output streams");
        }
        return (process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult());
    }

    public void Dispose()
    {
        _signer.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    // Just enough of the log's HTTP API for follow: /sth and /proof/consistency for a given tree.
    private sealed class StubLog : IDisposable
    {
        private readonly HttpListener _listener;
        private readonly Task _loop;
        private readonly CancellationTokenSource _disposing = new();
        private volatile Func<string, (int Status, string? Body)> _handler = _ => (404, null);
        private RequestPause? _pause;
        private int _requestCount;

        private sealed record RequestPause(TaskCompletionSource Arrived, TaskCompletionSource Release);

        public StubLog()
        {
            for (var attempt = 0; attempt < 10; attempt++)
            {
                var port = PickFreePort();
                var url = $"http://127.0.0.1:{port}/";
                var listener = new HttpListener();
                listener.Prefixes.Add(url);
                try
                {
                    listener.Start();
                    _listener = listener;
                    Url = url;
                    _loop = Task.Run(Loop);
                    return;
                }
                catch (HttpListenerException) when (attempt < 9)
                {
                    listener.Close();
                }
            }

            throw new InvalidOperationException("could not bind StubLog listener");
        }

        public string Url { get; }

        public int RequestCount => Volatile.Read(ref _requestCount);

        public (Task Arrived, TaskCompletionSource Release) PauseNextRequest()
        {
            var pause = new RequestPause(
                new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously),
                new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
            Interlocked.Exchange(ref _pause, pause);
            return (pause.Arrived.Task, pause.Release);
        }

        private static int PickFreePort()
        {
            using var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            return ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        public void Serve(MerkleTree tree, long size, TreeHeadSigner signer, bool failProof = false)
        {
            var head = Json(signer.Sign(size, tree.RootHash(size), TestTrees.Now));
            _handler = url =>
            {
                if (url == "/sth")
                {
                    return (200, head);
                }
                if (failProof)
                {
                    return (500, "internal error");
                }
                var query = System.Web.HttpUtility.ParseQueryString(new Uri("http://x" + url).Query);
                var from = long.Parse(query["from"]!);
                var to = long.Parse(query["to"]!);
                return (200, Json(new ConsistencyProof { From = from, To = to, Proof = tree.ConsistencyProof(from, to) }));
            };
        }

        public void ServeRawSth(string rawBody) =>
            _handler = url => url == "/sth" ? (200, rawBody) : (404, null);

        private async Task Loop()
        {
            while (_listener.IsListening)
            {
                HttpListenerContext context;
                try
                {
                    context = await _listener.GetContextAsync();
                }
                catch (Exception) when (!_listener.IsListening)
                {
                    return;
                }

                Interlocked.Increment(ref _requestCount);
                var pause = Interlocked.Exchange(ref _pause, null);
                if (pause is not null)
                {
                    pause.Arrived.TrySetResult();
                    try
                    {
                        await pause.Release.Task.WaitAsync(_disposing.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                }
                var (status, body) = _handler(context.Request.RawUrl!);
                context.Response.StatusCode = status;
                if (body is not null)
                {
                    await context.Response.OutputStream.WriteAsync(Encoding.UTF8.GetBytes(body));
                }
                context.Response.Close();
            }
        }

        public void Dispose()
        {
            _disposing.Cancel();
            _listener.Stop();
            _loop.Wait(TimeSpan.FromSeconds(5));
            _listener.Close();
            _disposing.Dispose();
        }
    }
}
