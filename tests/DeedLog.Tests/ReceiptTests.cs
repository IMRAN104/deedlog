using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DeedLog.Core;

namespace DeedLog.Tests;

public class ReceiptTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 9, 30, 0, TimeSpan.Zero);

    [Fact]
    public void Leaf_bytes_do_not_depend_on_metadata_order()
    {
        var a = Entry(new() { ["matter"] = "LAND-0042", ["kind"] = "deed" });
        var b = Entry(new() { ["kind"] = "deed", ["matter"] = "LAND-0042" });

        Assert.Equal(a.ToLeafData(), b.ToLeafData());
    }

    [Fact]
    public void Every_field_of_the_entry_changes_the_leaf_hash()
    {
        var entry = Entry(new() { ["kind"] = "deed" });
        var hash = entry.LeafHash();

        Assert.NotEqual(hash, (entry with { SubmittedAt = entry.SubmittedAt + 1 }).LeafHash());
        Assert.NotEqual(hash, (entry with { DocumentHash = TestTrees.Flip(entry.DocumentHash) }).LeafHash());
        Assert.NotEqual(hash, (entry with { Metadata = new Dictionary<string, string> { ["kind"] = "deeds" } }).LeafHash());
        Assert.NotEqual(hash, (entry with { Metadata = new Dictionary<string, string> { ["kin"] = "ddeed" } }).LeafHash());
    }

    [Fact]
    public void Metadata_limits_are_enforced()
    {
        Assert.Null(LogEntry.CheckMetadata(null));
        Assert.Null(LogEntry.CheckMetadata(new Dictionary<string, string> { ["kind"] = "deed" }));
        Assert.Null(LogEntry.CheckMetadata(Enumerable.Range(0, LogEntry.MaxMetadataEntries).ToDictionary(i => $"k{i}", _ => "v")));
        Assert.Null(LogEntry.CheckMetadata(new Dictionary<string, string> { [new string('k', LogEntry.MaxKeyLength)] = "v" }));
        Assert.Null(LogEntry.CheckMetadata(new Dictionary<string, string> { ["k"] = new string('x', LogEntry.MaxValueLength) }));

        Assert.NotNull(LogEntry.CheckMetadata(new Dictionary<string, string> { [""] = "x" }));
        Assert.NotNull(LogEntry.CheckMetadata(new Dictionary<string, string> { ["   "] = "x" }));
        Assert.NotNull(LogEntry.CheckMetadata(new Dictionary<string, string> { [new string('k', LogEntry.MaxKeyLength + 1)] = "x" }));
        Assert.NotNull(LogEntry.CheckMetadata(new Dictionary<string, string> { ["k"] = null! }));
        Assert.NotNull(LogEntry.CheckMetadata(new Dictionary<string, string> { ["k"] = new string('x', LogEntry.MaxValueLength + 1) }));
        Assert.NotNull(LogEntry.CheckMetadata(Enumerable.Range(0, LogEntry.MaxMetadataEntries + 1).ToDictionary(i => $"k{i}", _ => "v")));
    }

    [Fact]
    public void Receipts_verify_for_every_leaf_and_fail_when_touched()
    {
        using var signer = TreeHeadSigner.Generate();
        var entries = Enumerable.Range(0, 37)
            .Select(i => Entry(new() { ["n"] = i.ToString() }, submittedAt: i))
            .ToList();
        var tree = TestTrees.Build(entries.Select(e => e.LeafHash()));
        var head = signer.Sign(tree.Size, tree.RootHash(), Now);

        for (var i = 0; i < entries.Count; i++)
        {
            var receipt = new Receipt
            {
                LeafIndex = i,
                Entry = entries[i],
                InclusionProof = tree.InclusionProof(i, tree.Size),
                TreeHead = head,
            };

            var check = LogChecks.VerifyReceipt(receipt, signer.PublicKey);
            Assert.True(check.Ok, $"leaf {i}: {check.Message}");

            var edited = receipt with { Entry = receipt.Entry with { Metadata = new Dictionary<string, string> { ["n"] = "edited" } } };
            Assert.False(LogChecks.VerifyReceipt(edited, signer.PublicKey).Ok, $"leaf {i}: edited metadata should fail");
            Assert.False(LogChecks.VerifyReceipt(receipt with { LeafIndex = (i + 1) % entries.Count }, signer.PublicKey).Ok, $"leaf {i}: wrong index should fail");
            Assert.False(LogChecks.VerifyReceipt(receipt with { TreeHead = head with { TreeSize = head.TreeSize + 1 } }, signer.PublicKey).Ok, $"leaf {i}: wrong tree size should fail");
        }
    }

    [Fact]
    public void Receipt_survives_a_json_round_trip()
    {
        using var signer = TreeHeadSigner.Generate();
        var entry = Entry(new() { ["kind"] = "kyc", ["note"] = "জমির দলিল" });
        var tree = TestTrees.Build([MerkleHash.Leaf([1]), entry.LeafHash(), MerkleHash.Leaf([2])]);
        var receipt = new Receipt
        {
            LeafIndex = 1,
            Entry = entry,
            InclusionProof = tree.InclusionProof(1, 3),
            TreeHead = signer.Sign(3, tree.RootHash(), Now),
        };

        var json = JsonSerializer.Serialize(receipt, DeedLogJson.Options);
        var back = JsonSerializer.Deserialize<Receipt>(json, DeedLogJson.Options)!;

        Assert.True(LogChecks.VerifyReceipt(back, signer.PublicKey).Ok);
    }

    [Fact]
    public void Null_receipt_fails_cleanly()
    {
        using var signer = TreeHeadSigner.Generate();

        var result = LogChecks.VerifyReceipt(null!, signer.PublicKey);

        Assert.False(result.Ok);
        Assert.False(string.IsNullOrWhiteSpace(result.Message));
    }

    [Theory]
    [InlineData("treeHead")]
    [InlineData("entry")]
    [InlineData("inclusionProof")]
    [InlineData("entry.metadata")]
    [InlineData("entry.metadata.kind")]
    [InlineData("treeHead.rootHash")]
    [InlineData("treeHead.signature")]
    public void Receipts_with_null_fields_fail_cleanly(string path)
    {
        var (json, key) = SignedReceiptJson();
        var parts = path.Split('.');
        var parent = parts[..^1].Aggregate(json, (node, name) => node[name]!.AsObject());
        parent[parts[^1]] = null;

        var receipt = JsonSerializer.Deserialize<Receipt>(json.ToJsonString(), DeedLogJson.Options)!;

        Assert.False(LogChecks.VerifyReceipt(receipt, key).Ok);
    }

    [Fact]
    public void Hex_fields_must_be_strings()
    {
        var (json, _) = SignedReceiptJson();
        json["treeHead"]!["rootHash"] = 123;

        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<Receipt>(json.ToJsonString(), DeedLogJson.Options));
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("abcd", false)]
    [InlineData("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85", false)]
    [InlineData("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550", false)]
    [InlineData("zzb0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", false)]
    [InlineData("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", true)]
    [InlineData("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", true)]
    public void TryDecodeHash_validates_length_and_hex(string? input, bool expected)
    {
        var ok = Hex.TryDecodeHash(input, out var hash);

        Assert.Equal(expected, ok);
        if (expected)
        {
            Assert.Equal(MerkleHash.Empty(), hash);
        }
        else
        {
            Assert.Empty(hash);
        }
    }

    [Fact]
    public void Timestamps_outside_the_calendar_do_not_crash_the_check()
    {
        using var signer = TreeHeadSigner.Generate();
        var entry = Entry(new() { ["kind"] = "deed" });
        var root = entry.LeafHash();
        var stamp = long.MaxValue;
        var head = new SignedTreeHead
        {
            TreeSize = 1,
            RootHash = root,
            Timestamp = stamp,
            Signature = SignRaw(signer, SignedTreeHead.BytesToSign(1, root, stamp)),
        };
        var receipt = new Receipt { LeafIndex = 0, Entry = entry, InclusionProof = [], TreeHead = head };

        var result = LogChecks.VerifyReceipt(receipt, signer.PublicKey);

        Assert.True(result.Ok);
        Assert.Contains(stamp.ToString(), result.Message);
    }

    private static byte[] SignRaw(TreeHeadSigner signer, byte[] data)
    {
        using var key = NSec.Cryptography.Key.Import(
            NSec.Cryptography.SignatureAlgorithm.Ed25519,
            signer.ExportPrivateKey(),
            NSec.Cryptography.KeyBlobFormat.RawPrivateKey);
        return NSec.Cryptography.SignatureAlgorithm.Ed25519.Sign(key, data);
    }

    private static (JsonObject Json, byte[] Key) SignedReceiptJson()
    {
        using var signer = TreeHeadSigner.Generate();
        var entry = Entry(new() { ["kind"] = "kyc" });
        var tree = TestTrees.Build([MerkleHash.Leaf([1]), entry.LeafHash()]);
        var receipt = new Receipt
        {
            LeafIndex = 1,
            Entry = entry,
            InclusionProof = tree.InclusionProof(1, 2),
            TreeHead = signer.Sign(2, tree.RootHash(), Now),
        };
        return (JsonSerializer.SerializeToNode(receipt, DeedLogJson.Options)!.AsObject(), signer.PublicKey);
    }

    private static LogEntry Entry(Dictionary<string, string> metadata, long submittedAt = 1_764_581_400_000) => new()
    {
        DocumentHash = SHA256.HashData(Encoding.UTF8.GetBytes("deed of sale, plot 17")),
        SubmittedAt = submittedAt,
        Metadata = metadata,
    };
}
