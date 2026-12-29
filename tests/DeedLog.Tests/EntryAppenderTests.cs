using System.Threading.Channels;
using DeedLog.Api;
using DeedLog.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace DeedLog.Tests;

public sealed class EntryAppenderTests : IDisposable
{
    private readonly TreeHeadSigner _signer = TreeHeadSigner.Generate();
    private readonly TransparencyLog _log;
    private readonly InMemoryLeafStore _store = new();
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
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _store.Gate = gate;

        var first = Submit("doc 0");
        await _store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var rest = Enumerable.Range(1, 4).Select(i => Submit($"doc {i}")).ToList();
        var stopping = _appender.StopAsync(CancellationToken.None);
        _store.Gate = null;
        gate.SetResult();
        await stopping.WaitAsync(TimeSpan.FromSeconds(5));

        var receipts = await Task.WhenAll(rest.Prepend(first)).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal([0L, 1, 2, 3, 4], receipts.Select(r => r.LeafIndex).Order());
        Assert.Equal(5, _log.Size);
        Assert.Equal(5, _store.Rows.Count);
        Assert.Equal(5, _store.BatchSizes.Sum());
    }

    [Fact]
    public async Task Batching_caps_each_commit_at_256_and_partitions_all_submissions()
    {
        await _appender.StartAsync(CancellationToken.None);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _store.Gate = gate;

        var first = Submit("doc 0");
        await _store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // While batch 1 is paused in storage, queue 300 more entries so the next drain exceeds 256.
        var queued = Enumerable.Range(1, 300).Select(i => Submit($"doc {i}")).ToList();
        _store.Gate = null;
        gate.SetResult();

        var receipts = await Task.WhenAll(queued.Prepend(first)).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(Enumerable.Range(0, 301).Select(i => (long)i), receipts.Select(r => r.LeafIndex).Order());
        Assert.Equal(301, _store.BatchSizes.Sum());
        Assert.All(_store.BatchSizes, size => Assert.InRange(size, 1, 256));
        Assert.Contains(256, _store.BatchSizes);

        await _appender.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task SubmitAsync_honors_cancellation_token()
    {
        await _appender.StartAsync(CancellationToken.None);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _appender.SubmitAsync(TestTrees.HashOf("pre-cancelled"), new Dictionary<string, string>(), cancelled.Token));
        Assert.Equal(0, _log.Size);

        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _store.Gate = gate;
        using var inFlightCts = new CancellationTokenSource();
        var pending = _appender.SubmitAsync(TestTrees.HashOf("cancelled-in-flight"), new Dictionary<string, string>(), inFlightCts.Token);
        await _store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        inFlightCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(TimeSpan.FromSeconds(5)));

        _store.Gate = null;
        gate.SetResult();
        await _appender.StopAsync(CancellationToken.None);
        Assert.Equal(1, _log.Size);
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
        Assert.Throws<InvalidOperationException>(() => _ = log.CurrentHead);

        log.Load([]);

        Assert.Throws<InvalidOperationException>(() => log.Load([]));

        var first = log.PublicKey;
        first[0] ^= 0xff;
        Assert.Equal(_signer.PublicKey, log.PublicKey);
    }

    [Fact]
    public void TransparencyLog_failed_load_leaves_tree_empty_so_retry_does_not_duplicate_prefix()
    {
        var log = new TransparencyLog(_signer, TimeProvider.System);
        var leaf0 = TestTrees.HashOf("leaf 0");
        var leaf1 = TestTrees.HashOf("leaf 1");

        Assert.Throws<ArgumentException>(() => log.Load([leaf0, new byte[MerkleHash.Size - 1]]));
        Assert.Equal(0, log.Size);
        Assert.Throws<InvalidOperationException>(() => _ = log.CurrentHead);

        log.Load([leaf0, leaf1]);

        var expected = new MerkleTree();
        expected.Append(leaf0);
        expected.Append(leaf1);
        Assert.Equal(2, log.Size);
        Assert.Equal(2, log.CurrentHead.TreeSize);
        Assert.Equal(expected.RootHash(), log.CurrentHead.RootHash);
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

        var firstError = await Assert.ThrowsAsync<EntryCommittedException>(() => first.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.IsType<ObjectDisposedException>(firstError.InnerException);
        var queuedError = await Assert.ThrowsAsync<InvalidOperationException>(() => queued.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.IsType<ObjectDisposedException>(queuedError.InnerException);

        Assert.True(_lifetime.Stopped);
        Assert.Single(_store.Rows);
        await Assert.ThrowsAsync<ChannelClosedException>(() => Submit("after broken"));

        await _appender.StopAsync(CancellationToken.None);
    }

    private Task<Receipt> Submit(string document) =>
        _appender.SubmitAsync(
            TestTrees.HashOf(document),
            new Dictionary<string, string>(),
            CancellationToken.None);

    public void Dispose()
    {
        _appender.Dispose();
        _signer.Dispose();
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
