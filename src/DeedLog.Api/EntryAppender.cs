using System.Threading.Channels;
using DeedLog.Api.Storage;
using DeedLog.Core;

namespace DeedLog.Api;

/// <summary>
/// The single writer. Requests queue up on a channel and one loop drains them, so leaf indices are
/// handed out in order with no gaps no matter how many submissions arrive at once.
/// </summary>
public sealed class EntryAppender(
    TransparencyLog log,
    ILeafStore store,
    TimeProvider clock,
    IHostApplicationLifetime lifetime,
    ILogger<EntryAppender> logger) : BackgroundService
{
    // Cap batch size to bound per-batch commit latency.
    private const int MaxBatch = 256;

    // Bound queued submissions so burst traffic applies backpressure instead of growing memory unboundedly.
    private const int MaxQueue = 10_000;

    private readonly Channel<Pending> _queue = Channel.CreateBounded<Pending>(new BoundedChannelOptions(MaxQueue)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.Wait,
    });

    // Set when storage and the in-memory tree no longer agree. From then on nothing is appended.
    private Exception? _broken;

    public async Task<Receipt> SubmitAsync(byte[] documentHash, IReadOnlyDictionary<string, string> metadata, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(documentHash);
        ArgumentNullException.ThrowIfNull(metadata);
        if (documentHash.Length != MerkleHash.Size)
        {
            throw new ArgumentException($"document hash must be {MerkleHash.Size} bytes", nameof(documentHash));
        }

        var pending = new Pending(documentHash, metadata, new TaskCompletionSource<Receipt>(TaskCreationOptions.RunContinuationsAsynchronously));
        await _queue.Writer.WriteAsync(pending, ct);

        // If the caller goes away after this point the entry still gets logged, it just never
        // sees the receipt. It can fetch a proof later by index.
        return await pending.Done.Task.WaitAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var reader = _queue.Reader;
        try
        {
            while (await reader.WaitToReadAsync(stoppingToken))
            {
                await AppendNextBatchAsync(reader);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }

        // Shutting down: take no new entries, but finish the ones callers are already waiting on.
        _queue.Writer.TryComplete();
        while (await reader.WaitToReadAsync(CancellationToken.None))
        {
            await AppendNextBatchAsync(reader);
        }
    }

    private async Task AppendNextBatchAsync(ChannelReader<Pending> reader)
    {
        var batch = new List<Pending>(MaxBatch);
        while (batch.Count < MaxBatch && reader.TryRead(out var next))
        {
            batch.Add(next);
        }

        if (_broken is not null)
        {
            Fail(batch, new InvalidOperationException("the log stopped accepting entries after an earlier failure", _broken));
            return;
        }

        List<StoredLeaf> leaves;
        try
        {
            leaves = BuildLeaves(batch);
            await store.AppendAsync(leaves, CancellationToken.None);
        }
        catch (Exception e)
        {
            // The transaction rolled back and the tree was not touched, so the next batch can
            // safely reuse the same indices.
            logger.LogError(e, "could not store a batch of {Count} entries", batch.Count);
            Fail(batch, e);
            return;
        }

        try
        {
            CompleteBatch(batch, leaves);
        }
        catch (Exception e)
        {
            // The rows are committed but the tree did not take them. Carrying on would hand out
            // indices that are already in the table, so stop and let a restart rebuild from storage.
            _broken = e;
            logger.LogCritical(e, "batch of {Count} entries was stored but not added to the tree, stopping", batch.Count);
            Fail(batch, new EntryCommittedException(e));
            _queue.Writer.TryComplete();
            lifetime.StopApplication();
        }
    }

    private List<StoredLeaf> BuildLeaves(List<Pending> batch)
    {
        var firstIndex = log.Size;
        var submittedAt = clock.GetUtcNow().ToUnixTimeMilliseconds();

        var leaves = new List<StoredLeaf>(batch.Count);
        for (var i = 0; i < batch.Count; i++)
        {
            var entry = new LogEntry
            {
                DocumentHash = batch[i].DocumentHash,
                SubmittedAt = submittedAt,
                Metadata = batch[i].Metadata,
            };
            leaves.Add(new StoredLeaf(firstIndex + i, entry, entry.LeafHash()));
        }
        return leaves;
    }

    private void CompleteBatch(List<Pending> batch, List<StoredLeaf> leaves)
    {
        var head = log.Append(leaves.Select(l => l.LeafHash).ToList());

        var receipts = new Receipt[batch.Count];
        for (var i = 0; i < batch.Count; i++)
        {
            var (_, proof) = log.InclusionProof(leaves[i].Index, head.TreeSize);
            receipts[i] = new Receipt
            {
                LeafIndex = leaves[i].Index,
                Entry = leaves[i].Entry,
                InclusionProof = proof,
                TreeHead = head,
            };
        }

        for (var i = 0; i < batch.Count; i++)
        {
            batch[i].Done.TrySetResult(receipts[i]);
        }

        logger.LogInformation("appended {Count} entries, tree size now {Size}", batch.Count, head.TreeSize);
    }

    private static void Fail(List<Pending> batch, Exception e)
    {
        foreach (var pending in batch)
        {
            pending.Done.TrySetException(e);
        }
    }

    private sealed record Pending(
        byte[] DocumentHash,
        IReadOnlyDictionary<string, string> Metadata,
        TaskCompletionSource<Receipt> Done);
}

/// <summary>
/// The entry was written to storage but the log could not hand out its receipt. It reappears after
/// a restart, so callers must not treat this as a rejection and resubmit.
/// </summary>
public sealed class EntryCommittedException(Exception inner)
    : Exception("the entry was stored but its receipt could not be produced", inner);
