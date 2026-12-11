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
    ILogger<EntryAppender> logger) : BackgroundService
{
    // Draining whatever is queued into one transaction and one signature is what keeps throughput
    // sane under load. The cap bounds how long a single batch holds things up.
    private const int MaxBatch = 256;

    private readonly Channel<Pending> _queue = Channel.CreateBounded<Pending>(new BoundedChannelOptions(10_000)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.Wait,
    });

    public async Task<Receipt> SubmitAsync(byte[] documentHash, IReadOnlyDictionary<string, string> metadata, CancellationToken ct)
    {
        var pending = new Pending(documentHash, metadata, new TaskCompletionSource<Receipt>(TaskCreationOptions.RunContinuationsAsynchronously));
        await _queue.Writer.WriteAsync(pending, ct);

        // If the caller goes away after this point the entry still gets logged, it just never
        // sees the receipt. It can fetch a proof later by index.
        return await pending.Done.Task.WaitAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var batch = new List<Pending>(MaxBatch);
        var reader = _queue.Reader;

        while (await reader.WaitToReadAsync(stoppingToken))
        {
            batch.Clear();
            while (batch.Count < MaxBatch && reader.TryRead(out var next))
            {
                batch.Add(next);
            }

            try
            {
                await AppendBatchAsync(batch, stoppingToken);
            }
            catch (Exception e)
            {
                // Nothing reached the tree, because storage is written first. Fail the callers and
                // keep serving; the next batch reuses the same indices.
                logger.LogError(e, "could not append a batch of {Count} entries", batch.Count);
                foreach (var pending in batch)
                {
                    pending.Done.TrySetException(e);
                }
            }
        }
    }

    private async Task AppendBatchAsync(List<Pending> batch, CancellationToken ct)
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

        await store.AppendAsync(leaves, ct);
        var head = log.Append(leaves.Select(l => l.LeafHash).ToList());

        for (var i = 0; i < batch.Count; i++)
        {
            var (_, proof) = log.InclusionProof(leaves[i].Index, head.TreeSize);
            batch[i].Done.TrySetResult(new Receipt
            {
                LeafIndex = leaves[i].Index,
                Entry = leaves[i].Entry,
                InclusionProof = proof,
                TreeHead = head,
            });
        }

        logger.LogInformation("appended {Count} entries, tree size now {Size}", batch.Count, head.TreeSize);
    }

    private sealed record Pending(
        byte[] DocumentHash,
        IReadOnlyDictionary<string, string> Metadata,
        TaskCompletionSource<Receipt> Done);
}
