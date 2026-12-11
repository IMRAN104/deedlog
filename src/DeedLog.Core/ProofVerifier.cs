namespace DeedLog.Core;

/// <summary>
/// Client side proof checks. These follow the iterative algorithms in RFC 9162 sections 2.1.3.2 and
/// 2.1.4.2, which verify the proofs RFC 6962 generates without needing the tree.
/// </summary>
public static class ProofVerifier
{
    public static bool VerifyInclusion(
        long leafIndex,
        long treeSize,
        ReadOnlySpan<byte> leafHash,
        IReadOnlyList<byte[]> proof,
        ReadOnlySpan<byte> rootHash)
    {
        if (proof is null || leafIndex < 0 || leafIndex >= treeSize)
        {
            return false;
        }
        if (leafHash.Length != MerkleHash.Size || rootHash.Length != MerkleHash.Size)
        {
            return false;
        }

        // fn walks up from the leaf, sn from the last leaf. When they meet, fn is on the right edge of
        // the tree, where a node may have no right sibling and is carried up unchanged.
        var fn = leafIndex;
        var sn = treeSize - 1;
        var r = leafHash.ToArray();

        foreach (var p in proof)
        {
            if (p is not { Length: MerkleHash.Size } || sn == 0)
            {
                return false;
            }

            if ((fn & 1) == 1 || fn == sn)
            {
                r = MerkleHash.Node(p, r);
                if ((fn & 1) == 0)
                {
                    while ((fn & 1) == 0 && fn != 0)
                    {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            }
            else
            {
                r = MerkleHash.Node(r, p);
            }

            fn >>= 1;
            sn >>= 1;
        }

        return sn == 0 && MerkleHash.AreEqual(r, rootHash);
    }

    public static bool VerifyConsistency(
        long oldSize,
        long newSize,
        ReadOnlySpan<byte> oldRoot,
        ReadOnlySpan<byte> newRoot,
        IReadOnlyList<byte[]> proof)
    {
        if (proof is null || oldSize < 0 || oldSize > newSize)
        {
            return false;
        }
        if (oldRoot.Length != MerkleHash.Size || newRoot.Length != MerkleHash.Size)
        {
            return false;
        }
        // Every tree extends the empty one, but only if the old root really is the empty root.
        if (oldSize == 0)
        {
            return proof.Count == 0
                && MerkleHash.AreEqual(oldRoot, MerkleHash.Empty())
                && (newSize != 0 || MerkleHash.AreEqual(newRoot, oldRoot));
        }
        if (oldSize == newSize)
        {
            return proof.Count == 0 && MerkleHash.AreEqual(oldRoot, newRoot);
        }
        if (proof.Count == 0 || proof.Any(p => p is not { Length: MerkleHash.Size }))
        {
            return false;
        }

        // When the old tree is a perfect subtree of the new one, the generator leaves its root out
        // of the proof because the verifier already holds it.
        var path = new List<byte[]>(proof.Count + 1);
        if ((oldSize & (oldSize - 1)) == 0)
        {
            path.Add(oldRoot.ToArray());
        }
        path.AddRange(proof);

        var fn = oldSize - 1;
        var sn = newSize - 1;
        while ((fn & 1) == 1)
        {
            fn >>= 1;
            sn >>= 1;
        }

        // fr rebuilds the old root and sr the new root from the same path. Both must come out right,
        // which is what ties the old tree to the start of the new one.
        var fr = path[0];
        var sr = path[0];

        for (var i = 1; i < path.Count; i++)
        {
            var c = path[i];
            if (sn == 0)
            {
                return false;
            }

            if ((fn & 1) == 1 || fn == sn)
            {
                fr = MerkleHash.Node(c, fr);
                sr = MerkleHash.Node(c, sr);
                if ((fn & 1) == 0)
                {
                    while ((fn & 1) == 0 && fn != 0)
                    {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            }
            else
            {
                sr = MerkleHash.Node(sr, c);
            }

            fn >>= 1;
            sn >>= 1;
        }

        return sn == 0 && MerkleHash.AreEqual(fr, oldRoot) && MerkleHash.AreEqual(sr, newRoot);
    }
}
