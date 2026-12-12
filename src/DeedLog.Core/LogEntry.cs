using System.Buffers.Binary;
using System.Text;
using System.Text.Json.Serialization;

namespace DeedLog.Core;

/// <summary>
/// What gets logged for one document version: its SHA-256, when the log accepted it, and a few
/// metadata strings. Never the document itself.
/// </summary>
public sealed record LogEntry
{
    public const int MaxMetadataEntries = 16;
    public const int MaxKeyLength = 64;
    public const int MaxValueLength = 1024;

    private const byte FormatVersion = 0;

    [JsonConverter(typeof(HexBytesConverter))]
    public required byte[] DocumentHash { get; init; }

    /// <summary>Milliseconds since the Unix epoch, UTC, set by the log when it accepted the entry.</summary>
    public required long SubmittedAt { get; init; }

    public IReadOnlyDictionary<string, string> Metadata { get; init; } = new Dictionary<string, string>();

    public byte[] LeafHash() => MerkleHash.Leaf(ToLeafData());

    /// <summary>
    /// The exact bytes that are hashed into the tree. Anyone with the receipt can rebuild them,
    /// so this layout is part of the format and must not change without bumping the version byte.
    /// </summary>
    public byte[] ToLeafData()
    {
        if (DocumentHash is not { Length: MerkleHash.Size })
        {
            throw new InvalidOperationException("document hash must be a 32 byte SHA-256");
        }
        if (Metadata is null)
        {
            throw new InvalidOperationException("metadata must be an object, not null");
        }
        if (Metadata.Count > ushort.MaxValue)
        {
            throw new InvalidOperationException("too many metadata entries");
        }
        if (Metadata.Any(p => p.Key is null || p.Value is null))
        {
            throw new InvalidOperationException("metadata keys and values must be strings");
        }

        // Keys are sorted so the same metadata always hashes the same way, whatever order the
        // JSON arrived in.
        var pairs = Metadata
            .OrderBy(p => p.Key, StringComparer.Ordinal)
            .Select(p => (Key: Encoding.UTF8.GetBytes(p.Key), Value: Encoding.UTF8.GetBytes(p.Value)))
            .ToList();

        var length = checked(1 + 8 + MerkleHash.Size + 2 + pairs.Sum(p => checked(2 + p.Key.Length + 4 + p.Value.Length)));
        var bytes = new byte[length];
        var span = bytes.AsSpan();

        span[0] = FormatVersion;
        BinaryPrimitives.WriteInt64BigEndian(span[1..], SubmittedAt);
        DocumentHash.CopyTo(span[9..]);
        BinaryPrimitives.WriteUInt16BigEndian(span[(9 + MerkleHash.Size)..], (ushort)pairs.Count);

        var at = 9 + MerkleHash.Size + 2;
        foreach (var (key, value) in pairs)
        {
            if (key.Length > ushort.MaxValue)
            {
                throw new InvalidOperationException("metadata key is too long");
            }
            BinaryPrimitives.WriteUInt16BigEndian(span[at..], (ushort)key.Length);
            key.CopyTo(span[(at + 2)..]);
            at += 2 + key.Length;
            BinaryPrimitives.WriteUInt32BigEndian(span[at..], (uint)value.Length);
            value.CopyTo(span[(at + 4)..]);
            at += 4 + value.Length;
        }

        return bytes;
    }

    /// <summary>Returns null when the metadata is acceptable, otherwise a reason to give the caller.</summary>
    public static string? CheckMetadata(IReadOnlyDictionary<string, string>? metadata)
    {
        if (metadata is null)
        {
            return null;
        }
        if (metadata.Count > MaxMetadataEntries)
        {
            return $"at most {MaxMetadataEntries} metadata entries are allowed";
        }
        foreach (var (key, value) in metadata)
        {
            if (string.IsNullOrWhiteSpace(key) || key.Length > MaxKeyLength)
            {
                return $"metadata keys must be 1 to {MaxKeyLength} characters";
            }
            if (value is null || value.Length > MaxValueLength)
            {
                return $"metadata value for '{key}' must be a string of at most {MaxValueLength} characters";
            }
        }
        return null;
    }
}
