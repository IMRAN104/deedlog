using DeedLog.Api;
using DeedLog.Api.Storage;
using DeedLog.Core;

var builder = WebApplication.CreateBuilder(args);

var databasePath = builder.Configuration["DeedLog:DatabasePath"] ?? "data/deedlog.db";
var keyPath = builder.Configuration["DeedLog:KeyPath"] ?? "data/log.key";

builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.WriteIndented = true);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ILeafStore>(new SqliteLeafStore(databasePath));
builder.Services.AddSingleton(sp => SigningKeyFile.LoadOrCreate(keyPath, sp.GetRequiredService<ILogger<Program>>()));
builder.Services.AddSingleton<TransparencyLog>();
builder.Services.AddSingleton<EntryAppender>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<EntryAppender>());

var app = builder.Build();

var store = app.Services.GetRequiredService<ILeafStore>();
var log = app.Services.GetRequiredService<TransparencyLog>();
// Startup is intentionally fail-fast: if the store cannot be opened, loaded, or rebuilt into the
// tree, the process exits rather than serving an empty or partial tree head.
await store.InitializeAsync();
var stored = await store.LoadAllAsync();

// The entry columns are what the tree commits to, so leaf hashes are recomputed from them rather
// than read back. The stored leaf_hash is only a convenience for reading the table by hand.
var leafHashes = new List<byte[]>(stored.Count);
foreach (var leaf in stored)
{
    var hash = leaf.Entry.LeafHash();
    if (!MerkleHash.AreEqual(hash, leaf.LeafHash))
    {
        app.Logger.LogWarning("leaf {Index}: stored leaf_hash does not match its entry, using the entry", leaf.Index);
    }
    leafHashes.Add(hash);
}
log.Load(leafHashes);
app.Logger.LogInformation(
    "loaded {Count} leaves from {Path}, root {Root}",
    stored.Count, databasePath, Hex.Encode(log.CurrentHead.RootHash));

app.MapPost("/entries", async (SubmitEntry body, EntryAppender appender, CancellationToken ct) =>
{
    if (!Hex.TryDecodeHash(body.DocumentHash, out var documentHash))
    {
        return Results.BadRequest(new { error = "documentHash must be a SHA-256 as 64 hex characters" });
    }
    if (LogEntry.CheckMetadata(body.Metadata) is { } problem)
    {
        return Results.BadRequest(new { error = problem });
    }

    try
    {
        var receipt = await appender.SubmitAsync(documentHash, body.Metadata ?? new Dictionary<string, string>(), ct);
        return Results.Ok(receipt);
    }
    catch (Exception e) when (e is not OperationCanceledException)
    {
        return Results.Problem("the log is not accepting entries right now", statusCode: StatusCodes.Status503ServiceUnavailable);
    }
});

app.MapGet("/sth", (TransparencyLog log) => log.CurrentHead);

app.MapGet("/public-key", (TransparencyLog log) =>
    new { algorithm = "Ed25519", publicKey = Convert.ToBase64String(log.PublicKey) });

app.MapGet("/proof/inclusion", (long index, long? size, TransparencyLog log) =>
{
    // Read the size once, after the head: a batch can land at any moment, and the check and the
    // message have to agree. The tree is never smaller than the head that was signed for it.
    var treeSize = size ?? log.CurrentHead.TreeSize;
    var available = log.Size;
    if (treeSize > available || index < 0 || index >= treeSize)
    {
        return Results.BadRequest(new { error = $"need 0 <= index < size <= {available}, got index {index} and size {treeSize}" });
    }

    var (leafHash, proof) = log.InclusionProof(index, treeSize);
    return Results.Ok(new InclusionProofResponse(index, treeSize, Hex.Encode(leafHash), proof.Select(p => Hex.Encode(p)).ToList()));
});

app.MapGet("/proof/consistency", (long from, long? to, TransparencyLog log) =>
{
    var newSize = to ?? log.CurrentHead.TreeSize;
    var available = log.Size;
    if (from < 0 || from > newSize || newSize > available)
    {
        return Results.BadRequest(new { error = $"need 0 <= from <= to <= {available}, got from {from} and to {newSize}" });
    }

    return Results.Ok(new ConsistencyProof { From = from, To = newSize, Proof = log.ConsistencyProof(from, newSize) });
});

app.Run();

internal sealed record SubmitEntry(string? DocumentHash, Dictionary<string, string>? Metadata);

internal sealed record InclusionProofResponse(long LeafIndex, long TreeSize, string LeafHash, IReadOnlyList<string> Proof);

public partial class Program;
