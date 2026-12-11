using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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
        Assert.NotNull(LogEntry.CheckMetadata(new Dictionary<string, string> { [""] = "x" }));
        Assert.NotNull(LogEntry.CheckMetadata(new Dictionary<string, string> { ["k"] = new string('x', 1025) }));
        Assert.NotNull(LogEntry.CheckMetadata(Enumerable.Range(0, 17).ToDictionary(i => $"k{i}", _ => "v")));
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

            Assert.True(LogChecks.VerifyReceipt(receipt, signer.PublicKey).Ok);

            var edited = receipt with { Entry = receipt.Entry with { Metadata = new Dictionary<string, string> { ["n"] = "edited" } } };
            Assert.False(LogChecks.VerifyReceipt(edited, signer.PublicKey).Ok);
            Assert.False(LogChecks.VerifyReceipt(receipt with { LeafIndex = (i + 1) % entries.Count }, signer.PublicKey).Ok);
            Assert.False(LogChecks.VerifyReceipt(receipt with { TreeHead = head with { TreeSize = head.TreeSize + 1 } }, signer.PublicKey).Ok);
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

    private static LogEntry Entry(Dictionary<string, string> metadata, long submittedAt = 1_764_581_400_000) => new()
    {
        DocumentHash = SHA256.HashData(Encoding.UTF8.GetBytes("deed of sale, plot 17")),
        SubmittedAt = submittedAt,
        Metadata = metadata,
    };
}
