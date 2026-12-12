using System.Text.Json;
using DeedLog.Core;

namespace DeedLog.Tests;

public class TreeHeadTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 9, 30, 0, TimeSpan.Zero);

    [Fact]
    public void Signed_tree_head_verifies_with_the_log_key()
    {
        using var signer = TreeHeadSigner.Generate();
        var head = signer.Sign(5, MerkleHash.Leaf([1]), Now);

        Assert.True(head.HasValidSignature(signer.PublicKey));
        Assert.Equal(Now.ToUnixTimeMilliseconds(), head.Timestamp);
    }

    [Fact]
    public void Forged_tree_heads_are_rejected()
    {
        using var signer = TreeHeadSigner.Generate();
        using var stranger = TreeHeadSigner.Generate();
        var head = signer.Sign(5, MerkleHash.Leaf([1]), Now);

        Assert.False((head with { TreeSize = 6 }).HasValidSignature(signer.PublicKey));
        Assert.False((head with { Timestamp = head.Timestamp - 1 }).HasValidSignature(signer.PublicKey));
        Assert.False((head with { RootHash = TestTrees.Flip(head.RootHash) }).HasValidSignature(signer.PublicKey));
        Assert.False((head with { Signature = TestTrees.Flip(head.Signature, 100) }).HasValidSignature(signer.PublicKey));
        Assert.False(head.HasValidSignature(stranger.PublicKey));
        Assert.False(stranger.Sign(5, head.RootHash, Now).HasValidSignature(signer.PublicKey));
    }

    [Fact]
    public void Empty_tree_heads_must_carry_the_empty_root()
    {
        using var signer = TreeHeadSigner.Generate();
        var bogusRoot = MerkleHash.Leaf([1]);

        Assert.True(signer.Sign(0, MerkleHash.Empty(), Now).HasValidSignature(signer.PublicKey));
        Assert.Throws<ArgumentException>(() => signer.Sign(0, bogusRoot, Now));
        Assert.Throws<ArgumentOutOfRangeException>(() => signer.Sign(-1, MerkleHash.Empty(), Now));

        var timestamp = Now.ToUnixTimeMilliseconds();
        var forged = new SignedTreeHead
        {
            TreeSize = 0,
            RootHash = bogusRoot,
            Timestamp = timestamp,
            Signature = TestTrees.SignRaw(signer, SignedTreeHead.BytesToSign(0, bogusRoot, timestamp)),
        };
        Assert.False(forged.HasValidSignature(signer.PublicKey));
    }

    [Fact]
    public void Signed_head_keeps_its_own_copy_of_the_root()
    {
        using var signer = TreeHeadSigner.Generate();
        var root = MerkleHash.Leaf([4]);
        var head = signer.Sign(1, root, Now);

        root[0] ^= 0xff;

        Assert.True(head.HasValidSignature(signer.PublicKey));
    }

    [Fact]
    public void Exported_key_signs_the_same_way_after_reload()
    {
        using var signer = TreeHeadSigner.Generate();
        using var reloaded = TreeHeadSigner.FromPrivateKey(signer.ExportPrivateKey());

        Assert.Equal(signer.PublicKey, reloaded.PublicKey);
        Assert.True(reloaded.Sign(1, MerkleHash.Empty(), Now).HasValidSignature(signer.PublicKey));
    }

    [Fact]
    public void Tree_head_survives_a_json_round_trip()
    {
        using var signer = TreeHeadSigner.Generate();
        var head = signer.Sign(3, MerkleHash.Leaf([9]), Now);

        var json = JsonSerializer.Serialize(head, DeedLogJson.Options);
        var back = JsonSerializer.Deserialize<SignedTreeHead>(json, DeedLogJson.Options)!;

        Assert.Contains(Hex.Encode(head.RootHash), json);
        Assert.True(back.HasValidSignature(signer.PublicKey));
    }

    [Fact]
    public void Client_moves_forward_only_to_consistent_extensions()
    {
        using var signer = TreeHeadSigner.Generate();
        var leaves = TestTrees.RandomLeaves(20, 41);
        var tree = TestTrees.Build(leaves);
        var old = signer.Sign(7, tree.RootHash(7), Now);
        var current = signer.Sign(20, tree.RootHash(20), Now.AddMinutes(1));
        var proof = new ConsistencyProof { From = 7, To = 20, Proof = tree.ConsistencyProof(7, 20) };

        Assert.True(LogChecks.VerifyExtension(old, current, proof, signer.PublicKey).Ok);
        Assert.True(LogChecks.VerifyExtension(current, current, null, signer.PublicKey).Ok);

        var shrunk = LogChecks.VerifyExtension(current, old, null, signer.PublicKey);
        Assert.False(shrunk.Ok);
        Assert.Contains("rolled back", shrunk.Message);

        Assert.False(LogChecks.VerifyExtension(old, current, null, signer.PublicKey).Ok);
        Assert.False(LogChecks.VerifyExtension(old, current, proof with { From = 6 }, signer.PublicKey).Ok);
        Assert.False(LogChecks.VerifyExtension(current, current, proof with { From = 20, Proof = null! }, signer.PublicKey).Ok);
        Assert.False(LogChecks.VerifyExtension(old, current with { TreeSize = 21 }, proof, signer.PublicKey).Ok);
    }

    [Fact]
    public void Client_rejects_a_rewritten_history_even_when_properly_signed()
    {
        using var signer = TreeHeadSigner.Generate();
        var leaves = TestTrees.RandomLeaves(10, 42);
        var honest = TestTrees.Build(leaves);
        var trusted = signer.Sign(6, honest.RootHash(6), Now);

        leaves[2] = TestTrees.Flip(leaves[2]);
        var rewritten = TestTrees.Build(leaves);

        var grown = signer.Sign(10, rewritten.RootHash(), Now.AddMinutes(1));
        var proof = new ConsistencyProof { From = 6, To = 10, Proof = rewritten.ConsistencyProof(6, 10) };
        var result = LogChecks.VerifyExtension(trusted, grown, proof, signer.PublicKey);
        Assert.False(result.Ok);
        Assert.Contains("rewrote its history", result.Message);

        var sameSize = signer.Sign(6, rewritten.RootHash(6), Now.AddMinutes(1));
        var empty = new ConsistencyProof { From = 6, To = 6, Proof = [] };
        var sameSizeRewrite = LogChecks.VerifyExtension(trusted, sameSize, empty, signer.PublicKey);
        Assert.False(sameSizeRewrite.Ok);
        Assert.Contains("roots differ", sameSizeRewrite.Message);

        var bogusProof = new ConsistencyProof { From = 6, To = 6, Proof = [MerkleHash.Leaf([1])] };
        var nonEmptySameSize = LogChecks.VerifyExtension(trusted, trusted, bogusProof, signer.PublicKey);
        Assert.False(nonEmptySameSize.Ok);
        Assert.DoesNotContain("roots differ", nonEmptySameSize.Message);
        Assert.Contains("empty", nonEmptySameSize.Message);
    }

    [Fact]
    public void HasValidSignature_rejects_malformed_heads_and_keys()
    {
        using var signer = TreeHeadSigner.Generate();
        var head = signer.Sign(3, MerkleHash.Leaf([5]), Now);

        Assert.False((head with { TreeSize = -1 }).HasValidSignature(signer.PublicKey));
        Assert.False((head with { RootHash = new byte[MerkleHash.Size - 1] }).HasValidSignature(signer.PublicKey));
        Assert.False((head with { Signature = null! }).HasValidSignature(signer.PublicKey));
        Assert.False(head.HasValidSignature(new byte[31]));
        Assert.False(head.HasValidSignature(new byte[33]));
        Assert.False(head.HasValidSignature([]));
    }
}
