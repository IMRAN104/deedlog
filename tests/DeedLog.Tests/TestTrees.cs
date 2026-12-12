using DeedLog.Core;

namespace DeedLog.Tests;

internal static class TestTrees
{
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
