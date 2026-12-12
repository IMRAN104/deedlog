using System.Text.Json.Serialization;

namespace DeedLog.Core;

/// <summary>
/// What a submitter keeps: the entry, where it sits in the tree, the path to the root and the signed
/// tree head that root belongs to. Enough to check the entry offline with only the log's public key.
/// </summary>
public sealed record Receipt
{
    public required long LeafIndex { get; init; }

    public required LogEntry Entry { get; init; }

    [JsonConverter(typeof(HexListConverter))]
    public required IReadOnlyList<byte[]> InclusionProof { get; init; }

    public required SignedTreeHead TreeHead { get; init; }
}

public sealed record ConsistencyProof
{
    public required long From { get; init; }

    public required long To { get; init; }

    [JsonConverter(typeof(HexListConverter))]
    public required IReadOnlyList<byte[]> Proof { get; init; }
}

public sealed record CheckResult(bool Ok, string Message)
{
    public static CheckResult Pass(string message) => new(true, message);

    public static CheckResult Fail(string message) => new(false, message);
}

public static class LogChecks
{
    /// <summary>Checks a receipt offline: tree head signature, then the entry's path to that root.</summary>
    public static CheckResult VerifyReceipt(Receipt receipt, ReadOnlySpan<byte> publicKey)
    {
        if (receipt is null)
        {
            return CheckResult.Fail("receipt is missing");
        }
        if (receipt.TreeHead is null || receipt.Entry is null || receipt.InclusionProof is null)
        {
            return CheckResult.Fail("receipt is missing its tree head, entry or inclusion proof");
        }

        var head = receipt.TreeHead;
        if (!head.HasValidSignature(publicKey))
        {
            return CheckResult.Fail("tree head signature is not valid for this public key");
        }

        byte[] leafHash;
        try
        {
            leafHash = receipt.Entry.LeafHash();
        }
        catch (InvalidOperationException e)
        {
            return CheckResult.Fail($"entry is malformed: {e.Message}");
        }

        if (!ProofVerifier.VerifyInclusion(receipt.LeafIndex, head.TreeSize, leafHash, receipt.InclusionProof, head.RootHash))
        {
            return CheckResult.Fail(
                $"inclusion proof does not lead from leaf {receipt.LeafIndex} to the signed root of tree size {head.TreeSize}");
        }

        return CheckResult.Pass(
            $"leaf {receipt.LeafIndex} is in the signed tree of size {head.TreeSize} " +
            $"(root {Hex.Encode(head.RootHash)[..16]}..., signed {Format(head.Timestamp)})");
    }

    /// <summary>
    /// Decides whether a client that trusts <paramref name="trusted"/> may move on to
    /// <paramref name="candidate"/>. Anything other than a signed, consistent extension is rejected.
    /// </summary>
    public static CheckResult VerifyExtension(
        SignedTreeHead trusted,
        SignedTreeHead candidate,
        ConsistencyProof? proof,
        ReadOnlySpan<byte> publicKey)
    {
        if (trusted is null || candidate is null)
        {
            return CheckResult.Fail("a tree head is missing");
        }
        if (proof is { Proof: null })
        {
            return CheckResult.Fail("the consistency proof has no proof hashes");
        }
        if (!trusted.HasValidSignature(publicKey))
        {
            return CheckResult.Fail("the old tree head signature is not valid for this public key");
        }
        if (!candidate.HasValidSignature(publicKey))
        {
            return CheckResult.Fail("the new tree head signature is not valid for this public key");
        }
        if (candidate.TreeSize < trusted.TreeSize)
        {
            return CheckResult.Fail(
                $"the log shrank from {trusted.TreeSize} to {candidate.TreeSize} leaves, it has been rolled back");
        }

        var path = proof?.Proof ?? [];
        if (proof is not null && (proof.From != trusted.TreeSize || proof.To != candidate.TreeSize))
        {
            return CheckResult.Fail(
                $"proof is for {proof.From} -> {proof.To}, expected {trusted.TreeSize} -> {candidate.TreeSize}");
        }
        if (proof is null && candidate.TreeSize != trusted.TreeSize)
        {
            return CheckResult.Fail("a consistency proof is needed when the tree has grown");
        }

        if (!ProofVerifier.VerifyConsistency(trusted.TreeSize, candidate.TreeSize, trusted.RootHash, candidate.RootHash, path))
        {
            if (candidate.TreeSize == trusted.TreeSize)
            {
                return MerkleHash.AreEqual(trusted.RootHash, candidate.RootHash)
                    ? CheckResult.Fail(
                        $"both tree heads claim {trusted.TreeSize} leaves with the same root, so the consistency proof must be empty")
                    : CheckResult.Fail(
                        $"both tree heads claim {trusted.TreeSize} leaves but the roots differ, the log rewrote its history");
            }
            return CheckResult.Fail(
                $"the tree of size {candidate.TreeSize} is not an extension of the tree of size {trusted.TreeSize}, " +
                "the log rewrote its history");
        }

        return CheckResult.Pass(
            candidate.TreeSize == trusted.TreeSize
                ? $"tree heads agree at size {trusted.TreeSize}"
                : $"tree of size {candidate.TreeSize} is a consistent extension of size {trusted.TreeSize}");
    }

    private static string Format(long unixMilliseconds) =>
        unixMilliseconds >= DateTimeOffset.MinValue.ToUnixTimeMilliseconds()
        && unixMilliseconds <= DateTimeOffset.MaxValue.ToUnixTimeMilliseconds()
            ? DateTimeOffset.FromUnixTimeMilliseconds(unixMilliseconds).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'")
            : $"at unix time {unixMilliseconds} ms";
}
