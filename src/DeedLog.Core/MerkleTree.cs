using System.Numerics;

namespace DeedLog.Core;

/// <summary>
/// An append-only RFC 6962 Merkle tree held in memory. Produces roots, inclusion proofs and
/// consistency proofs for the current size or any earlier size.
/// </summary>
/// <remarks>
/// Not thread safe. The API wraps it with a lock and only the append worker writes to it.
/// </remarks>
public sealed class MerkleTree
{
    // _levels[0] holds the leaf hashes. _levels[k][i] is the root of the perfect subtree covering
    // leaves [i * 2^k, (i + 1) * 2^k). Keeping every complete subtree means any subtree the RFC
    // recursion asks for can be built from O(log n) cached hashes instead of rehashing the leaves.
    private readonly List<List<byte[]>> _levels = [[]];

    public long Size => _levels[0].Count;

    public void Append(ReadOnlySpan<byte> leafHash)
    {
        if (leafHash.Length != MerkleHash.Size)
        {
            throw new ArgumentException($"leaf hash must be {MerkleHash.Size} bytes, got {leafHash.Length}");
        }

        _levels[0].Add(leafHash.ToArray());

        // Each time the new leaf closes off a pair, the parent subtree is complete and gets cached.
        var level = 0;
        var index = Size - 1;
        while ((index & 1) == 1)
        {
            var row = _levels[level];
            var parent = MerkleHash.Node(row[(int)index - 1], row[(int)index]);
            level++;
            if (_levels.Count == level)
            {
                _levels.Add([]);
            }
            _levels[level].Add(parent);
            index >>= 1;
        }
    }

    public byte[] LeafHash(long index)
    {
        if (index < 0 || index >= Size)
        {
            throw new ArgumentOutOfRangeException(nameof(index), $"no leaf {index} in a tree of size {Size}");
        }
        return (byte[])_levels[0][(int)index].Clone();
    }

    public byte[] RootHash() => RootHash(Size);

    public byte[] RootHash(long size)
    {
        CheckSize(size, nameof(size));
        return size == 0 ? MerkleHash.Empty() : SubtreeHash(0, size);
    }

    /// <summary>RFC 6962 section 2.1.1: PATH(index, D[0:size]), ordered from the leaf up.</summary>
    public IReadOnlyList<byte[]> InclusionProof(long index, long size)
    {
        CheckSize(size, nameof(size));
        if (index < 0 || index >= size)
        {
            throw new ArgumentOutOfRangeException(nameof(index), $"leaf {index} is not inside a tree of size {size}");
        }

        var proof = new List<byte[]>();
        AddPath(index, 0, size, proof);
        return proof;
    }

    /// <summary>RFC 6962 section 2.1.2: PROOF(oldSize, D[0:newSize]).</summary>
    public IReadOnlyList<byte[]> ConsistencyProof(long oldSize, long newSize)
    {
        CheckSize(newSize, nameof(newSize));
        if (oldSize < 0 || oldSize > newSize)
        {
            throw new ArgumentOutOfRangeException(nameof(oldSize), $"old size {oldSize} must be between 0 and {newSize}");
        }

        var proof = new List<byte[]>();

        // The RFC defines no proof from the empty tree, and every tree extends it, so the proof is empty.
        if (oldSize == 0 || oldSize == newSize)
        {
            return proof;
        }

        AddSubproof(oldSize, 0, newSize, true, proof);
        return proof;
    }

    // PATH(m, D[n]) for the n leaves starting at `start`.
    private void AddPath(long m, long start, long n, List<byte[]> proof)
    {
        if (n == 1)
        {
            return;
        }

        var k = LargestPowerOfTwoBelow(n);
        if (m < k)
        {
            AddPath(m, start, k, proof);
            proof.Add(SubtreeHash(start + k, n - k));
        }
        else
        {
            AddPath(m - k, start + k, n - k, proof);
            proof.Add(SubtreeHash(start, k));
        }
    }

    // SUBPROOF(m, D[n], b). `completeOldTree` is the RFC's b flag: true while the subtree we are in
    // is still the whole old tree, whose root the verifier already has, so it is left out.
    private void AddSubproof(long m, long start, long n, bool completeOldTree, List<byte[]> proof)
    {
        if (m == n)
        {
            if (!completeOldTree)
            {
                proof.Add(SubtreeHash(start, n));
            }
            return;
        }

        var k = LargestPowerOfTwoBelow(n);
        if (m <= k)
        {
            AddSubproof(m, start, k, completeOldTree, proof);
            proof.Add(SubtreeHash(start + k, n - k));
        }
        else
        {
            AddSubproof(m - k, start + k, n - k, false, proof);
            proof.Add(SubtreeHash(start, k));
        }
    }

    // MTH(D[start:start + count]). Every range the RFC recursion produces starts on a multiple of the
    // next power of two at or above its count, so its left part is always a cached perfect subtree.
    // Cached hashes are copied on the way out so callers can't change the tree through them.
    private byte[] SubtreeHash(long start, long count)
    {
        if (BitOperations.IsPow2(count))
        {
            var level = BitOperations.Log2((ulong)count);
            return (byte[])_levels[level][(int)(start >> level)].Clone();
        }

        var k = LargestPowerOfTwoBelow(count);
        return MerkleHash.Node(SubtreeHash(start, k), SubtreeHash(start + k, count - k));
    }

    // The k in the RFC: the largest power of two strictly smaller than n, for n > 1.
    internal static long LargestPowerOfTwoBelow(long n) => 1L << BitOperations.Log2((ulong)(n - 1));

    private void CheckSize(long size, string name)
    {
        if (size < 0 || size > Size)
        {
            throw new ArgumentOutOfRangeException(name, $"size {size} is outside 0..{Size}");
        }
    }
}
