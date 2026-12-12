using DeedLog.Core;

namespace DeedLog.Tests;

public class MerkleTreeTests
{
    private const int MaxSize = 300;

    [Fact]
    public void Empty_tree_root_is_the_hash_of_nothing()
    {
        var tree = new MerkleTree();

        Assert.Equal(0, tree.Size);
        Assert.Equal(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            Convert.ToHexString(tree.RootHash()).ToLowerInvariant());
    }

    [Fact]
    public void Single_leaf_root_is_the_leaf_hash()
    {
        var leaf = MerkleHash.Leaf([1, 2, 3]);
        var tree = TestTrees.Build([leaf]);

        Assert.Equal(leaf, tree.RootHash());
        Assert.Empty(tree.InclusionProof(0, 1));
    }

    [Fact]
    public void Leaf_and_node_hashes_use_different_prefixes()
    {
        var a = MerkleHash.Leaf([7]);
        var b = MerkleHash.Leaf([8]);
        byte[] concatenated = [.. a, .. b];

        Assert.NotEqual(MerkleHash.Node(a, b), MerkleHash.Leaf(concatenated));
    }

    [Theory]
    [InlineData(11)]
    [InlineData(12)]
    public void Root_matches_the_naive_oracle_at_every_size(int seed)
    {
        var leaves = TestTrees.RandomLeaves(MaxSize, seed);
        var tree = new MerkleTree();

        for (var size = 0; size <= MaxSize; size++)
        {
            var expected = NaiveMerkle.Root(leaves.Take(size).ToList());
            Assert.Equal(expected, tree.RootHash());

            if (size < MaxSize)
            {
                tree.Append(leaves[size]);
            }
        }

        // Historical roots have to come out the same once the tree has grown past them.
        for (var size = 0; size <= MaxSize; size++)
        {
            Assert.Equal(NaiveMerkle.Root(leaves.Take(size).ToList()), tree.RootHash(size));
        }
    }

    [Fact]
    public void Every_inclusion_proof_verifies_up_to_300_leaves()
    {
        var leaves = TestTrees.RandomLeaves(MaxSize, 21);
        var tree = TestTrees.Build(leaves);

        for (var size = 1; size <= MaxSize; size++)
        {
            var root = tree.RootHash(size);
            for (var index = 0; index < size; index++)
            {
                var proof = tree.InclusionProof(index, size);
                Assert.True(
                    ProofVerifier.VerifyInclusion(index, size, leaves[index], proof, root),
                    $"inclusion proof for leaf {index} in tree of size {size} did not verify");
            }
        }
    }

    [Fact]
    public void Inclusion_proofs_match_the_rfc_path_definition()
    {
        var leaves = TestTrees.RandomLeaves(MaxSize, 22);
        var tree = TestTrees.Build(leaves);
        var random = new Random(22);

        for (var size = 1; size <= MaxSize; size++)
        {
            var prefix = leaves.Take(size).ToList();
            var indices = size <= 40 ? Enumerable.Range(0, size) : [0, size - 1, random.Next(size)];
            foreach (var index in indices)
            {
                Assert.Equal(NaiveMerkle.Path(index, prefix), tree.InclusionProof(index, size));
            }
        }
    }

    [Fact]
    public void Tampered_inclusion_proofs_are_rejected()
    {
        var leaves = TestTrees.RandomLeaves(MaxSize, 23);
        var tree = TestTrees.Build(leaves);
        var random = new Random(23);

        for (var round = 0; round < 2000; round++)
        {
            var size = random.Next(2, MaxSize + 1);
            var index = random.Next(size);
            var root = tree.RootHash(size);
            var proof = tree.InclusionProof(index, size);
            var leaf = leaves[index];

            Assert.False(ProofVerifier.VerifyInclusion(index, size, TestTrees.Flip(leaf, random.Next(256)), proof, root));
            Assert.False(ProofVerifier.VerifyInclusion(index, size, leaf, proof, TestTrees.Flip(root, random.Next(256))));
            Assert.False(ProofVerifier.VerifyInclusion(index ^ 1, size, leaf, proof, root));
            Assert.False(ProofVerifier.VerifyInclusion(index, size, leaf, [.. proof, leaf], root));
            Assert.False(ProofVerifier.VerifyInclusion(index, size, leaf, proof.Take(proof.Count - 1).ToList(), root));

            var broken = proof.ToList();
            var at = random.Next(broken.Count);
            broken[at] = TestTrees.Flip(broken[at], random.Next(256));
            Assert.False(ProofVerifier.VerifyInclusion(index, size, leaf, broken, root));

            // A leaf from somewhere else in the tree must not pass with this leaf's proof.
            var other = random.Next(size);
            if (!leaves[other].SequenceEqual(leaf))
            {
                Assert.False(ProofVerifier.VerifyInclusion(index, size, leaves[other], proof, root));
            }
        }
    }

    [Fact]
    public void Inclusion_rejects_indices_outside_the_tree()
    {
        var leaves = TestTrees.RandomLeaves(5, 24);
        var tree = TestTrees.Build(leaves);

        Assert.False(ProofVerifier.VerifyInclusion(5, 5, leaves[0], [], tree.RootHash()));
        Assert.False(ProofVerifier.VerifyInclusion(-1, 5, leaves[0], [], tree.RootHash()));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.InclusionProof(-1, 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.InclusionProof(5, 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.InclusionProof(0, 6));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.RootHash(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.ConsistencyProof(-1, 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.ConsistencyProof(6, 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.ConsistencyProof(0, 6));
    }

    [Fact]
    public void Every_consistency_proof_matches_the_rfc_and_verifies_up_to_64_leaves()
    {
        const int size = 64;
        var leaves = TestTrees.RandomLeaves(size, 31);
        var tree = TestTrees.Build(leaves);

        for (var n = 0; n <= size; n++)
        {
            var prefix = leaves.Take(n).ToList();
            for (var m = 0; m <= n; m++)
            {
                var proof = tree.ConsistencyProof(m, n);
                Assert.Equal(NaiveMerkle.Proof(m, prefix), proof);
                Assert.True(
                    ProofVerifier.VerifyConsistency(m, n, tree.RootHash(m), tree.RootHash(n), proof),
                    $"consistency proof {m} -> {n} did not verify");
            }
        }
    }

    [Fact]
    public void Random_consistency_proofs_verify_up_to_300_leaves()
    {
        var leaves = TestTrees.RandomLeaves(MaxSize, 32);
        var tree = TestTrees.Build(leaves);
        var random = new Random(32);

        for (var round = 0; round < 3000; round++)
        {
            var n = random.Next(1, MaxSize + 1);
            var m = random.Next(1, n + 1);
            var proof = tree.ConsistencyProof(m, n);

            Assert.True(ProofVerifier.VerifyConsistency(m, n, tree.RootHash(m), tree.RootHash(n), proof));
            if (round % 10 == 0)
            {
                Assert.Equal(NaiveMerkle.Proof(m, leaves.Take(n).ToList()), proof);
            }
        }
    }

    [Fact]
    public void Tampered_consistency_proofs_are_rejected()
    {
        var leaves = TestTrees.RandomLeaves(MaxSize, 33);
        var tree = TestTrees.Build(leaves);
        var random = new Random(33);

        for (var round = 0; round < 2000; round++)
        {
            var n = random.Next(2, MaxSize + 1);
            var m = random.Next(1, n);
            var oldRoot = tree.RootHash(m);
            var newRoot = tree.RootHash(n);
            var proof = tree.ConsistencyProof(m, n);

            Assert.False(ProofVerifier.VerifyConsistency(m, n, TestTrees.Flip(oldRoot, random.Next(256)), newRoot, proof));
            Assert.False(ProofVerifier.VerifyConsistency(m, n, oldRoot, TestTrees.Flip(newRoot, random.Next(256)), proof));
            Assert.False(ProofVerifier.VerifyConsistency(m, n, newRoot, oldRoot, proof));
            Assert.False(ProofVerifier.VerifyConsistency(m, n, oldRoot, newRoot, [.. proof, oldRoot]));
            Assert.False(ProofVerifier.VerifyConsistency(m, n, oldRoot, newRoot, proof.Take(proof.Count - 1).ToList()));

            var broken = proof.ToList();
            var at = random.Next(broken.Count);
            broken[at] = TestTrees.Flip(broken[at], random.Next(256));
            Assert.False(ProofVerifier.VerifyConsistency(m, n, oldRoot, newRoot, broken));
        }
    }

    [Fact]
    public void A_rewritten_old_leaf_breaks_consistency_with_the_old_root()
    {
        var leaves = TestTrees.RandomLeaves(MaxSize, 34);
        var honest = TestTrees.Build(leaves);
        var random = new Random(34);

        for (var round = 0; round < 300; round++)
        {
            var n = random.Next(2, MaxSize + 1);
            var m = random.Next(1, n);
            var victim = random.Next(m);

            var rewritten = leaves.ToList();
            rewritten[victim] = TestTrees.Flip(rewritten[victim], random.Next(256));
            var forged = TestTrees.Build(rewritten.Take(n));

            // The operator rewrote leaf `victim` and serves its new tree with an honest proof for it.
            Assert.False(ProofVerifier.VerifyConsistency(
                m, n, honest.RootHash(m), forged.RootHash(n), forged.ConsistencyProof(m, n)));
        }
    }

    [Fact]
    public void Consistency_from_the_empty_tree_and_to_the_same_size()
    {
        var tree = TestTrees.Build(TestTrees.RandomLeaves(10, 35));
        var root = tree.RootHash();

        Assert.True(ProofVerifier.VerifyConsistency(0, 10, MerkleHash.Empty(), root, []));
        Assert.True(ProofVerifier.VerifyConsistency(10, 10, root, root, []));
        Assert.False(ProofVerifier.VerifyConsistency(10, 10, root, TestTrees.Flip(root), []));
        Assert.False(ProofVerifier.VerifyConsistency(4, 10, tree.RootHash(4), root, []));
        Assert.False(ProofVerifier.VerifyConsistency(10, 4, root, tree.RootHash(4), []));
    }

    [Fact]
    public void Empty_tree_consistency_needs_the_real_empty_root()
    {
        var empty = MerkleHash.Empty();
        var bogus = MerkleHash.Leaf([1]);
        var root = TestTrees.Build(TestTrees.RandomLeaves(5, 36)).RootHash();

        Assert.True(ProofVerifier.VerifyConsistency(0, 0, empty, empty, []));
        Assert.False(ProofVerifier.VerifyConsistency(0, 0, bogus, bogus, []));
        Assert.False(ProofVerifier.VerifyConsistency(0, 0, empty, bogus, []));
        Assert.False(ProofVerifier.VerifyConsistency(0, 5, bogus, root, []));
    }

    [Fact]
    public void Returned_hashes_are_copies_of_the_tree_state()
    {
        var leaves = TestTrees.RandomLeaves(8, 37);
        var tree = TestTrees.Build(leaves);
        var root = tree.RootHash();

        tree.RootHash()[0] ^= 0xff;
        tree.RootHash(4)[0] ^= 0xff;
        foreach (var hash in tree.InclusionProof(3, 8).Concat(tree.ConsistencyProof(3, 8)))
        {
            hash[0] ^= 0xff;
        }

        Assert.Equal(root, tree.RootHash());
        Assert.Equal(NaiveMerkle.Root(leaves.Take(4).ToList()), tree.RootHash(4));
    }

    [Fact]
    public void AreEqual_compares_bytes_and_lengths()
    {
        var a = MerkleHash.Leaf([1]);
        var b = (byte[])a.Clone();

        Assert.True(MerkleHash.AreEqual(a, b));
        Assert.False(MerkleHash.AreEqual(a, TestTrees.Flip(a)));
        Assert.False(MerkleHash.AreEqual(a, a[..31]));
    }

    [Fact]
    public void Wrong_length_hashes_throw_on_node_and_append()
    {
        var valid = MerkleHash.Leaf([1]);
        var shortHash = new byte[MerkleHash.Size - 1];
        var longHash = new byte[MerkleHash.Size + 1];
        var tree = new MerkleTree();

        Assert.Throws<ArgumentException>(() => MerkleHash.Node(shortHash, valid));
        Assert.Throws<ArgumentException>(() => MerkleHash.Node(valid, longHash));
        Assert.Throws<ArgumentException>(() => tree.Append(shortHash));
        Assert.Throws<ArgumentException>(() => tree.Append(longHash));
    }

    [Fact]
    public void LeafHash_returns_a_copy_and_rejects_out_of_range_indices()
    {
        var leaves = TestTrees.RandomLeaves(4, 38);
        var tree = TestTrees.Build(leaves);

        var copy = tree.LeafHash(2);
        Assert.Equal(leaves[2], copy);
        copy[0] ^= 0xff;
        Assert.Equal(leaves[2], tree.LeafHash(2));

        Assert.Throws<ArgumentOutOfRangeException>(() => tree.LeafHash(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => tree.LeafHash(4));
    }

    [Fact]
    public void ProofVerifier_rejects_null_and_wrong_length_inputs()
    {
        var leaves = TestTrees.RandomLeaves(4, 39);
        var tree = TestTrees.Build(leaves);
        var root = tree.RootHash();
        var oldRoot = tree.RootHash(2);
        var shortHash = new byte[MerkleHash.Size - 1];
        var inclusion = tree.InclusionProof(1, 4);
        var consistency = tree.ConsistencyProof(2, 4);

        Assert.False(ProofVerifier.VerifyInclusion(1, 4, leaves[1], null!, root));
        Assert.False(ProofVerifier.VerifyInclusion(1, 4, shortHash, inclusion, root));
        Assert.False(ProofVerifier.VerifyInclusion(1, 4, leaves[1], inclusion, shortHash));
        Assert.False(ProofVerifier.VerifyInclusion(1, 4, leaves[1], [shortHash, inclusion[1]], root));
        Assert.False(ProofVerifier.VerifyInclusion(1, 4, leaves[1], [null!, inclusion[1]], root));

        Assert.False(ProofVerifier.VerifyConsistency(2, 4, oldRoot, root, null!));
        Assert.False(ProofVerifier.VerifyConsistency(-1, 4, oldRoot, root, consistency));
        Assert.False(ProofVerifier.VerifyConsistency(2, 4, shortHash, root, consistency));
        Assert.False(ProofVerifier.VerifyConsistency(2, 4, oldRoot, shortHash, consistency));
        Assert.False(ProofVerifier.VerifyConsistency(2, 4, oldRoot, root, [shortHash]));
        Assert.False(ProofVerifier.VerifyConsistency(2, 4, oldRoot, root, [null!]));
    }
}
