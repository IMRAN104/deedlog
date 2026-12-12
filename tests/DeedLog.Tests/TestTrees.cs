using System.Security.Cryptography;
using System.Text;
using DeedLog.Api.Storage;
using DeedLog.Core;

namespace DeedLog.Tests;

internal static class TestTrees
{
    public static readonly DateTimeOffset Now = new(2026, 12, 1, 9, 30, 0, TimeSpan.Zero);

    public static byte[] HashOf(string text) => SHA256.HashData(Encoding.UTF8.GetBytes(text));

    public static List<byte[]> RandomLeaves(int count, int seed)
    {
        var random = new Random(seed);
        var leaves = new List<byte[]>(count);
        for (var i = 0; i < count; i++)
        {
            var data = new byte[random.Next(0, 64)];
            random.NextBytes(data);
            leaves.Add(MerkleHash.Leaf(data));
        }
        return leaves;
    }

    public static MerkleTree Build(IEnumerable<byte[]> leaves)
    {
        var tree = new MerkleTree();
        foreach (var leaf in leaves)
        {
            tree.Append(leaf);
        }
        return tree;
    }

    public static byte[] Flip(byte[] hash, int bit = 0)
    {
        var copy = (byte[])hash.Clone();
        copy[bit / 8 % copy.Length] ^= (byte)(1 << (bit % 8));
        return copy;
    }

    public static byte[] SignRaw(TreeHeadSigner signer, byte[] data)
    {
        using var key = NSec.Cryptography.Key.Import(
            NSec.Cryptography.SignatureAlgorithm.Ed25519,
            signer.ExportPrivateKey(),
            NSec.Cryptography.KeyBlobFormat.RawPrivateKey);
        return NSec.Cryptography.SignatureAlgorithm.Ed25519.Sign(key, data);
    }
}

internal sealed class InMemoryLeafStore : ILeafStore
{
    public List<StoredLeaf> Rows { get; } = [];

    public List<int> BatchSizes { get; } = [];

    public bool FailNext { get; set; }

    public bool FailLoad { get; set; }

    public TaskCompletionSource? Gate { get; set; }

    public Action? OnAfterAppend { get; set; }

    public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task InitializeAsync(CancellationToken ct = default) => Task.CompletedTask;

    public Task<IReadOnlyList<StoredLeaf>> LoadAllAsync(CancellationToken ct = default)
    {
        if (FailLoad)
        {
            throw new IOException("simulated load failure");
        }
        return Task.FromResult<IReadOnlyList<StoredLeaf>>(Rows.ToList());
    }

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
        BatchSizes.Add(leaves.Count);
        Rows.AddRange(leaves);
        OnAfterAppend?.Invoke();
    }
}
