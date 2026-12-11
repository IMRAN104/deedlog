using System.Buffers;
using System.Security.Cryptography;

namespace DeedLog.Core;

/// <summary>
/// RFC 6962 section 2.1 hashing: SHA-256 with a 0x00 prefix for leaves and 0x01 for interior nodes,
/// so a node can never be passed off as a leaf (second preimage protection).
/// </summary>
public static class MerkleHash
{
    public const int Size = 32;

    private const byte LeafPrefix = 0x00;
    private const byte NodePrefix = 0x01;

    /// <summary>Root of the empty tree: SHA-256 of the empty string.</summary>
    public static byte[] Empty() => SHA256.HashData(ReadOnlySpan<byte>.Empty);

    public static byte[] Leaf(ReadOnlySpan<byte> leafData)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(leafData.Length + 1);
        try
        {
            buffer[0] = LeafPrefix;
            leafData.CopyTo(buffer.AsSpan(1));
            return SHA256.HashData(buffer.AsSpan(0, leafData.Length + 1));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static byte[] Node(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != Size || right.Length != Size)
        {
            throw new ArgumentException($"node children must be {Size} byte hashes");
        }

        Span<byte> buffer = stackalloc byte[1 + 2 * Size];
        buffer[0] = NodePrefix;
        left.CopyTo(buffer[1..]);
        right.CopyTo(buffer[(1 + Size)..]);
        return SHA256.HashData(buffer);
    }

    public static bool AreEqual(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) =>
        CryptographicOperations.FixedTimeEquals(a, b);
}
