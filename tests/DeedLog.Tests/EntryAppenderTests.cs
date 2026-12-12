using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using DeedLog.Api;
using DeedLog.Api.Storage;
using DeedLog.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace DeedLog.Tests;

public sealed class EntryAppenderTests : IDisposable
{
    private readonly TreeHeadSigner _signer = TreeHeadSigner.Generate();
    private readonly TransparencyLog _log;
    private readonly FakeStore _store = new();
    private readonly FakeLifetime _lifetime = new();
    private readonly EntryAppender _appender;

    public EntryAppenderTests()
    {
        _log = new TransparencyLog(_signer, TimeProvider.System);
        _log.Load([]);
        _appender = new EntryAppender(_log, _store, TimeProvider.System, _lifetime, NullLogger<EntryAppender>.Instance);
    }

    [Fact]
    public async Task A_storage_failure_leaves_the_tree_alone_and_the_next_batch_reuses_the_index()
    {
        await _appender.StartAsync(CancellationToken.None);
        _store.FailNext = true;

        await Assert.ThrowsAsync<IOException>(() => Submit("first try"));
        Assert.Equal(0, _log.Size);

        var receipt = await Submit("second try");

        Assert.Equal(0, receipt.LeafIndex);
        Assert.Equal(1, _log.Size);
        Assert.Equal([0L], _store.Rows.Select(r => r.Index));
        Assert.True(LogChecks.VerifyReceipt(receipt, _signer.PublicKey).Ok);
        Assert.False(_lifetime.Stopped);

        await _appender.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Shutdown_finishes_the_entries_already_queued()
    {
        await _appender.StartAsync(CancellationToken.None);
        _store.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var submissions = Enumerable.Range(0, 5).Select(i => Submit($"doc {i}")).ToList();
        await _store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var stopping = _appender.StopAsync(CancellationToken.None);
        _store.Gate.SetResult();
        await stopping.WaitAsync(TimeSpan.FromSeconds(5));

        var receipts = await Task.WhenAll(submissions).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal([0L, 1, 2, 3, 4], receipts.Select(r => r.LeafIndex).Order());
        Assert.Equal(5, _log.Size);
        Assert.Equal(5, _store.Rows.Count);
    }

    [Fact]
    public async Task Null_inputs_throw_argument_null_exception()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            _appender.SubmitAsync(null!, new Dictionary<string, string>(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            _appender.SubmitAsync(new byte[MerkleHash.Size], null!, CancellationToken.None));

        var log = new TransparencyLog(_signer, TimeProvider.System);
        Assert.Throws<ArgumentNullException>(() => log.Load(null!));
        Assert.Throws<ArgumentNullException>(() => log.Append(null!));
    }

    [Fact]
    public async Task Wrong_length_document_hash_throws_argument_exception_on_submit()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _appender.SubmitAsync(new byte[MerkleHash.Size - 1], new Dictionary<string, string>(), cts.Token));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _appender.SubmitAsync(new byte[MerkleHash.Size + 1], new Dictionary<string, string>(), cts.Token));
    }

    [Fact]
    public void TransparencyLog_rejects_second_load_after_empty_load_and_copies_public_key()
    {
        var log = new TransparencyLog(_signer, TimeProvider.System);
        log.Load([]);

        Assert.Throws<InvalidOperationException>(() => log.Load([]));

        var first = log.PublicKey;
        first[0] ^= 0xff;
        Assert.Equal(_signer.PublicKey, log.PublicKey);
    }

    [Fact]
    public async Task Tree_failure_after_commit_stops_application_and_rejects_queued_and_new_entries()
    {
        await _appender.StartAsync(CancellationToken.None);
        _store.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var first = Submit("committed before tree failure");
        await _store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var queued = Submit("queued behind broken batch");
        _store.OnAfterAppend = () => _signer.Dispose();
        _store.Gate.SetResult();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => first.WaitAsync(TimeSpan.FromSeconds(5)));
        var queuedError = await Assert.ThrowsAsync<InvalidOperationException>(() => queued.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.IsType<ObjectDisposedException>(queuedError.InnerException);

        Assert.True(_lifetime.Stopped);
        Assert.Single(_store.Rows);
        await Assert.ThrowsAsync<ChannelClosedException>(() => Submit("after broken"));

        await _appender.StopAsync(CancellationToken.None);
    }

    private Task<Receipt> Submit(string document) =>
        _appender.SubmitAsync(
            SHA256.HashData(Encoding.UTF8.GetBytes(document)),
            new Dictionary<string, string>(),
            CancellationToken.None);

    public void Dispose()
    {
        _appender.Dispose();
        _signer.Dispose();
    }

    private sealed class FakeStore : ILeafStore
    {
        public List<StoredLeaf> Rows { get; } = [];

        public bool FailNext { get; set; }

        public TaskCompletionSource? Gate { get; set; }

        public Action? OnAfterAppend { get; set; }

        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task InitializeAsync(CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<StoredLeaf>> LoadAllAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<StoredLeaf>>(Rows.ToList());

        public async Task AppendAsync(IReadOnlyList<StoredLeaf> leaves, CancellationToken ct = default)
        {
            Entered.TrySetResult();
            if (Gate is { } gate)
            {
                await gate.Task;
            }
            if (FailNext)
            {
                FailNext = false;
                throw new IOException("disk full");
            }
            if (leaves.Any(l => Rows.Exists(r => r.Index == l.Index)))
            {
                throw new InvalidOperationException("duplicate leaf index");
            }
            Rows.AddRange(leaves);
            OnAfterAppend?.Invoke();
        }
    }

    private sealed class FakeLifetime : IHostApplicationLifetime
    {
        public bool Stopped { get; private set; }

        public CancellationToken ApplicationStarted => CancellationToken.None;

        public CancellationToken ApplicationStopping => CancellationToken.None;

        public CancellationToken ApplicationStopped => CancellationToken.None;

        public void StopApplication() => Stopped = true;
    }
}
