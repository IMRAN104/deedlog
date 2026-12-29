using System.Text.Json;
using System.Text.Json.Serialization;
using DeedLog.Api;
using DeedLog.Api.Storage;
using DeedLog.Core;
using Microsoft.Net.Http.Headers;

const int MaxRequestBodyBytes = 256 * 1024;

var builder = WebApplication.CreateBuilder(args);

var databasePath = builder.Configuration["DeedLog:DatabasePath"] ?? "data/deedlog.db";
var keyPath = builder.Configuration["DeedLog:KeyPath"] ?? "data/log.key";

builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = MaxRequestBodyBytes);
builder.Services.AddProblemDetails();
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.WriteIndented = true);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ILeafStore>(new SqliteLeafStore(databasePath));
builder.Services.AddSingleton(sp => SigningKeyFile.LoadOrCreate(keyPath, sp.GetRequiredService<ILogger<Program>>()));
builder.Services.AddSingleton<TransparencyLog>();
builder.Services.AddSingleton<EntryAppender>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<EntryAppender>());

var app = builder.Build();
app.UseStatusCodePages();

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

app.MapPost("/entries", async (HttpContext http, EntryAppender appender, ILogger<Program> logger, CancellationToken ct) =>
{
    if (!IsJsonContentType(http.Request.ContentType))
    {
        return Results.Problem(
            "Content-Type must be application/json",
            statusCode: StatusCodes.Status415UnsupportedMediaType);
    }

    if (http.Request.ContentLength > MaxRequestBodyBytes)
    {
        return Results.Problem(
            $"request body must not exceed {MaxRequestBodyBytes} bytes",
            statusCode: StatusCodes.Status413PayloadTooLarge);
    }

    using var buffer = new MemoryStream();
    var chunk = new byte[8192];
    try
    {
        int read;
        while ((read = await http.Request.Body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > MaxRequestBodyBytes)
            {
                return Results.Problem(
                    $"request body must not exceed {MaxRequestBodyBytes} bytes",
                    statusCode: StatusCodes.Status413PayloadTooLarge);
            }
            buffer.Write(chunk, 0, read);
        }
    }
    catch (BadHttpRequestException e) when (e.StatusCode == StatusCodes.Status413PayloadTooLarge)
    {
        return Results.Problem(
            $"request body must not exceed {MaxRequestBodyBytes} bytes",
            statusCode: StatusCodes.Status413PayloadTooLarge);
    }
    catch (BadHttpRequestException e) when (e.StatusCode == StatusCodes.Status400BadRequest)
    {
        return Results.Problem(
            "request body could not be read",
            statusCode: StatusCodes.Status400BadRequest);
    }

    if (buffer.Length == 0)
    {
        return Results.Problem("request body must be a JSON object", statusCode: StatusCodes.Status400BadRequest);
    }

    SubmitEntry? body;
    try
    {
        body = JsonSerializer.Deserialize<SubmitEntry>(buffer.GetBuffer().AsSpan(0, (int)buffer.Length), DeedLogJson.Options);
    }
    catch (JsonException)
    {
        return Results.Problem("request body must be valid JSON", statusCode: StatusCodes.Status400BadRequest);
    }

    if (body is null)
    {
        return Results.Problem("request body must be a JSON object", statusCode: StatusCodes.Status400BadRequest);
    }
    if (!Hex.TryDecodeHash(body.DocumentHash, out var documentHash))
    {
        return Results.Problem("documentHash must be a SHA-256 as 64 hex characters", statusCode: StatusCodes.Status400BadRequest);
    }
    if (LogEntry.CheckMetadata(body.Metadata) is { } problem)
    {
        return Results.Problem(problem, statusCode: StatusCodes.Status400BadRequest);
    }

    try
    {
        var receipt = await appender.SubmitAsync(documentHash, body.Metadata ?? new Dictionary<string, string>(), ct);
        return Results.Ok(receipt);
    }
    catch (EntryCommittedException e)
    {
        // Distinct from 503 so that 503 keeps meaning "nothing was written".
        logger.LogError(e, "entry was stored but its receipt could not be produced");
        return Results.Problem(
            "the entry may have been recorded but the log could not confirm it; do not resubmit",
            statusCode: StatusCodes.Status500InternalServerError);
    }
    catch (Exception e) when (e is not OperationCanceledException)
    {
        logger.LogError(e, "entry submission failed");
        return Results.Problem("the log is not accepting entries right now", statusCode: StatusCodes.Status503ServiceUnavailable);
    }
});

// The status page is one self-contained file compiled into the assembly, so there is no static
// file middleware and no other path starts serving files. Its headers apply to this route only.
var statusPage = LoadStatusPage();
app.MapMethods("/", [HttpMethods.Get, HttpMethods.Head], (HttpContext http) =>
{
    var headers = http.Response.Headers;
    headers.ContentSecurityPolicy =
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; " +
        "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    headers.XContentTypeOptions = "nosniff";
    headers["Referrer-Policy"] = "no-referrer";
    headers.CacheControl = "no-cache";
    return Results.Bytes(statusPage, "text/html; charset=utf-8");
});

app.MapGet("/sth", (TransparencyLog log) => log.CurrentHead);

app.MapGet("/public-key", (TransparencyLog log) =>
    new { algorithm = TreeHeadSigner.AlgorithmName, publicKey = Convert.ToBase64String(log.PublicKey) });

app.MapGet("/proof/inclusion", (long index, long? size, TransparencyLog log) =>
{
    // Read the size once, after the head: a batch can land at any moment, and the check and the
    // message have to agree. The tree is never smaller than the head that was signed for it.
    var treeSize = size ?? log.CurrentHead.TreeSize;
    var available = log.Size;
    if (treeSize > available || index < 0 || index >= treeSize)
    {
        return Results.Problem(
            $"need 0 <= index < size <= {available}, got index {index} and size {treeSize}",
            statusCode: StatusCodes.Status400BadRequest);
    }

    var (leafHash, proof) = log.InclusionProof(index, treeSize);
    return Results.Ok(new InclusionProofResponse
    {
        LeafIndex = index,
        TreeSize = treeSize,
        LeafHash = leafHash,
        Proof = proof,
    });
});

app.MapGet("/proof/consistency", (long from, long? to, TransparencyLog log) =>
{
    var newSize = to ?? log.CurrentHead.TreeSize;
    var available = log.Size;
    if (from < 0 || from > newSize || newSize > available)
    {
        return Results.Problem(
            $"need 0 <= from <= to <= {available}, got from {from} and to {newSize}",
            statusCode: StatusCodes.Status400BadRequest);
    }

    return Results.Ok(new ConsistencyProof { From = from, To = newSize, Proof = log.ConsistencyProof(from, newSize) });
});

app.Run();

static byte[] LoadStatusPage()
{
    using var stream = typeof(Program).Assembly.GetManifestResourceStream("DeedLog.Api.Pages.index.html")
        ?? throw new InvalidOperationException("status page resource DeedLog.Api.Pages.index.html is missing");
    using var copy = new MemoryStream();
    stream.CopyTo(copy);
    return copy.ToArray();
}

static bool IsJsonContentType(string? contentType)
{
    if (!MediaTypeHeaderValue.TryParse(contentType, out var mediaType))
    {
        return false;
    }
    if (!mediaType.Type.Equals("application", StringComparison.OrdinalIgnoreCase))
    {
        return false;
    }
    return mediaType.SubType.Equals("json", StringComparison.OrdinalIgnoreCase) ||
        (mediaType.Suffix.Equals("json", StringComparison.OrdinalIgnoreCase) &&
         mediaType.SubTypeWithoutSuffix.Length > 0);
}

internal sealed record SubmitEntry(string? DocumentHash, Dictionary<string, string>? Metadata);

internal sealed record InclusionProofResponse
{
    public required long LeafIndex { get; init; }

    public required long TreeSize { get; init; }

    [JsonConverter(typeof(HexBytesConverter))]
    public required byte[] LeafHash { get; init; }

    [JsonConverter(typeof(HexListConverter))]
    public required IReadOnlyList<byte[]> Proof { get; init; }
}

public partial class Program;
