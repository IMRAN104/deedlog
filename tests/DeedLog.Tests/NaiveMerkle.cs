using System.Security.Cryptography;

namespace DeedLog.Tests;

// The slow, obviously correct version: a line by line reading of RFC 6962 section 2.1 that rehashes
// everything from the raw leaf hashes on every call. The real tree is checked against this.
internal static class NaiveMerkle
{
    public static byte[] Root(IReadOnlyList<byte[]> leaves) => Mth(leaves.ToArray());

    public static List<byte[]> Path(long m, IReadOnlyList<byte[]> leaves) => PathOf((int)m, leaves.ToArray());

    public static List<byte[]> Proof(long m, IReadOnlyList<byte[]> leaves)
    {
        var d = leaves.ToArray();
        if (m == 0 || m == d.Length)
        {
            return [];
        }
        return SubProof((int)m, d, true);
    }

    private static byte[] Mth(byte[][] d)
    {
        if (d.Length == 0)
        {
            return SHA256.HashData(Array.Empty<byte>());
        }
        if (d.Length == 1)
        {
            return d[0];
        }
        var k = K(d.Length);
        return Node(Mth(d[..k]), Mth(d[k..]));
    }

    private static List<byte[]> PathOf(int m, byte[][] d)
    {
        if (d.Length == 1)
        {
            return [];
        }
        var k = K(d.Length);
        if (m < k)
        {
            var path = PathOf(m, d[..k]);
            path.Add(Mth(d[k..]));
            return path;
        }
        var right = PathOf(m - k, d[k..]);
        right.Add(Mth(d[..k]));
        return right;
    }

    private static List<byte[]> SubProof(int m, byte[][] d, bool b)
    {
        if (m == d.Length)
        {
            return b ? [] : [Mth(d)];
        }
        var k = K(d.Length);
        if (m <= k)
        {
            var proof = SubProof(m, d[..k], b);
            proof.Add(Mth(d[k..]));
            return proof;
        }
        var right = SubProof(m - k, d[k..], false);
        right.Add(Mth(d[..k]));
        return right;
    }

    private static int K(int n)
    {
        var k = 1;
        while (k * 2 < n)
        {
            k *= 2;
        }
        return k;
    }

    private static byte[] Node(byte[] left, byte[] right) =>
        SHA256.HashData([0x01, .. left, .. right]);
}
