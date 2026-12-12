using System.Buffers.Binary;
using System.Text;
using System.Text.Json.Serialization;
using NSec.Cryptography;

namespace DeedLog.Core;

/// <summary>The log's signed tree size, root hash and timestamp.</summary>
public sealed record SignedTreeHead
{
    public required long TreeSize { get; init; }

    [JsonConverter(typeof(HexBytesConverter))]
    public required byte[] RootHash { get; init; }

    /// <summary>Milliseconds since the Unix epoch, UTC.</summary>
    public required long Timestamp { get; init; }

    public required byte[] Signature { get; init; }

    // A fixed context string in front means a signature over a tree head can't be passed off as a
    // signature over anything else this key might sign later.
    private static readonly byte[] Context = Encoding.ASCII.GetBytes("deedlog tree head v1\0");

    /// <summary>Builds the signed payload in wire order: context, timestamp, tree size, root hash.</summary>
    public static byte[] BytesToSign(long treeSize, ReadOnlySpan<byte> rootHash, long timestamp)
    {
        if (rootHash.Length != MerkleHash.Size)
        {
            throw new ArgumentException($"root hash must be {MerkleHash.Size} bytes");
        }

        var bytes = new byte[Context.Length + 8 + 8 + MerkleHash.Size];
        var span = bytes.AsSpan();
        Context.CopyTo(span);
        span = span[Context.Length..];
        BinaryPrimitives.WriteInt64BigEndian(span, timestamp);
        BinaryPrimitives.WriteInt64BigEndian(span[8..], treeSize);
        rootHash.CopyTo(span[16..]);
        return bytes;
    }

    public bool HasValidSignature(ReadOnlySpan<byte> publicKey)
    {
        if (TreeSize < 0 || RootHash is not { Length: MerkleHash.Size } || Signature is null)
        {
            return false;
        }
        if (TreeSize == 0 && !MerkleHash.AreEqual(RootHash, MerkleHash.Empty()))
        {
            return false;
        }
        if (!PublicKey.TryImport(TreeHeadSigner.Algorithm, publicKey, KeyBlobFormat.RawPublicKey, out var key) || key is null)
        {
            return false;
        }
        return TreeHeadSigner.Algorithm.Verify(key, BytesToSign(TreeSize, RootHash, Timestamp), Signature);
    }
}

/// <summary>Holds the log's Ed25519 private key and signs tree heads with it.</summary>
public sealed class TreeHeadSigner : IDisposable
{
    public const string AlgorithmName = "Ed25519";

    internal static readonly SignatureAlgorithm Algorithm = SignatureAlgorithm.Ed25519;

    private readonly Key _key;

    private TreeHeadSigner(Key key)
    {
        _key = key;
    }

    // The API writes the key to disk on first start, so it has to be exportable.
    public static TreeHeadSigner Generate() =>
        new(Key.Create(Algorithm, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport }));

    public static TreeHeadSigner FromPrivateKey(ReadOnlySpan<byte> rawPrivateKey) =>
        new(Key.Import(
            Algorithm,
            rawPrivateKey,
            KeyBlobFormat.RawPrivateKey,
            new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport }));

    public byte[] PublicKey => _key.PublicKey.Export(KeyBlobFormat.RawPublicKey);

    public byte[] ExportPrivateKey() => _key.Export(KeyBlobFormat.RawPrivateKey);

    public SignedTreeHead Sign(long treeSize, ReadOnlySpan<byte> rootHash, DateTimeOffset at)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(treeSize);
        if (rootHash.Length != MerkleHash.Size)
        {
            throw new ArgumentException($"root hash must be {MerkleHash.Size} bytes", nameof(rootHash));
        }
        if (treeSize == 0 && !MerkleHash.AreEqual(rootHash, MerkleHash.Empty()))
        {
            throw new ArgumentException("empty tree must use the empty root hash", nameof(rootHash));
        }
        var timestamp = at.ToUnixTimeMilliseconds();
        return new SignedTreeHead
        {
            TreeSize = treeSize,
            RootHash = rootHash.ToArray(),
            Timestamp = timestamp,
            Signature = Algorithm.Sign(_key, SignedTreeHead.BytesToSign(treeSize, rootHash, timestamp)),
        };
    }

    public void Dispose() => _key.Dispose();
}
