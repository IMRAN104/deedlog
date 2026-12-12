using DeedLog.Core;

namespace DeedLog.Api;

/// <summary>
/// The in-memory tree plus the latest signed tree head. Reads can come from any request thread;
/// appends only ever come from <see cref="EntryAppender"/>.
/// </summary>
public sealed class TransparencyLog(TreeHeadSigner signer, TimeProvider clock)
{
    private readonly object _gate = new();
    private MerkleTree _tree = new();
    private SignedTreeHead? _head;

    private readonly byte[] _publicKey = signer.PublicKey;

    public SignedTreeHead CurrentHead =>
        Volatile.Read(ref _head) ?? throw new InvalidOperationException("log has not been loaded yet");

    public byte[] PublicKey => (byte[])_publicKey.Clone();

    public long Size
    {
        get
        {
            lock (_gate)
            {
                return _tree.Size;
            }
        }
    }

    // Called once at startup with the leaf hashes from storage. The tree head is signed fresh,
    // there is no need to persist old ones: clients keep the ones they care about.
    public void Load(IEnumerable<byte[]> leafHashes)
    {
        ArgumentNullException.ThrowIfNull(leafHashes);

        lock (_gate)
        {
            if (_head is not null)
            {
                throw new InvalidOperationException("log is already loaded");
            }
            var loaded = new MerkleTree();
            foreach (var hash in leafHashes)
            {
                loaded.Append(hash);
            }
            var head = signer.Sign(loaded.Size, loaded.RootHash(), clock.GetUtcNow());
            _tree = loaded;
            Volatile.Write(ref _head, head);
        }
    }

    /// <summary>Appends a batch and signs one tree head covering all of it.</summary>
    public SignedTreeHead Append(IReadOnlyList<byte[]> leafHashes)
    {
        ArgumentNullException.ThrowIfNull(leafHashes);

        lock (_gate)
        {
            foreach (var hash in leafHashes)
            {
                _tree.Append(hash);
            }
            return SignHead();
        }
    }

    public (byte[] LeafHash, IReadOnlyList<byte[]> Proof) InclusionProof(long index, long treeSize)
    {
        lock (_gate)
        {
            return (_tree.LeafHash(index), _tree.InclusionProof(index, treeSize));
        }
    }

    public IReadOnlyList<byte[]> ConsistencyProof(long from, long to)
    {
        lock (_gate)
        {
            return _tree.ConsistencyProof(from, to);
        }
    }

    private SignedTreeHead SignHead()
    {
        var head = signer.Sign(_tree.Size, _tree.RootHash(), clock.GetUtcNow());
        Volatile.Write(ref _head, head);
        return head;
    }
}
