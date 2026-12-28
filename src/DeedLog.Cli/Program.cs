using System.Net.Http.Json;
using System.Text.Json;
using DeedLog.Cli;
using DeedLog.Core;

const int ExitOk = 0;
const int ExitFailed = 1;
const int ExitBadInput = 2;

const string Usage = """
    DeedLog: check document fingerprints and signed log receipts.

    usage:
      deedlog verify <receipt.json> --key <public-key> [--document <file>]
          Check a receipt offline: the tree head signature and the inclusion proof.
          With --document, also check that the file matches the recorded fingerprint.
      deedlog check-consistency <old-sth.json> <new-sth.json> <proof.json> --key <public-key>
          Check offline that the newer tree head keeps every entry of the older one, in order.
      deedlog follow --log <url> --key <public-key> --state <last-sth.json>
          Fetch the log's latest tree head, prove it extends the saved one, then save it.
      deedlog hash <file>
          Print the file's SHA-256 fingerprint. Runs locally and sends nothing.

    example:
      deedlog verify receipt.json --key public-key.json --document sample.pdf

    <public-key> is a file holding the log's base64 Ed25519 public key, or the JSON from GET /public-key.
    exit codes: 0 verified, 1 verification failed, 2 bad input
    """;

if (args.Length == 0)
{
    Console.Error.WriteLine(Usage);
    return ExitBadInput;
}
if (args[0] is "-h" or "--help" or "help")
{
    Console.WriteLine(Usage);
    return ExitOk;
}

var rest = args.Skip(1);

try
{
    return args[0] switch
    {
        "verify" => Verify(Args.Parse(rest, 1, "key", "document")),
        "check-consistency" => CheckConsistency(Args.Parse(rest, 3, "key")),
        "follow" => await Follow(Args.Parse(rest, 0, "log", "key", "state")),
        "hash" => Hash(Args.Parse(rest, 1)),
        _ => throw new UsageException($"unknown command '{args[0]}'"),
    };
}
catch (HelpRequested)
{
    Console.WriteLine(Usage);
    return ExitOk;
}
catch (UsageException e)
{
    Console.Error.WriteLine($"error: {e.Message}");
    Console.Error.WriteLine();
    Console.Error.WriteLine(Usage);
    return ExitBadInput;
}
catch (Exception e) when (e is IOException or JsonException or FormatException or HttpRequestException or UnauthorizedAccessException or OperationCanceledException or ArgumentException)
{
    Console.Error.WriteLine($"error: {e.Message}");
    return ExitBadInput;
}

static int Verify(Args a)
{
    var receipt = Files.ReadJson<Receipt>(a.Positional(0, "receipt.json"));
    var key = Files.ReadPublicKey(a.Required("key"));

    var result = LogChecks.VerifyReceipt(receipt, key);
    if (result.Ok && a.Optional("document") is { } documentPath)
    {
        var actual = Files.Sha256(documentPath);
        if (!MerkleHash.AreEqual(actual, receipt.Entry.DocumentHash))
        {
            result = CheckResult.Fail(
                $"{documentPath} hashes to {Hex.Encode(actual)}, the receipt is for {Hex.Encode(receipt.Entry.DocumentHash)}");
        }
        else
        {
            result = result with { Message = $"{documentPath} matches the receipt; {result.Message}" };
        }
    }

    return Report(result);
}

static int CheckConsistency(Args a)
{
    var oldHead = Files.ReadJson<SignedTreeHead>(a.Positional(0, "old-sth.json"));
    var newHead = Files.ReadJson<SignedTreeHead>(a.Positional(1, "new-sth.json"));
    var proof = Files.ReadJson<ConsistencyProof>(a.Positional(2, "proof.json"));
    var key = Files.ReadPublicKey(a.Required("key"));

    return Report(LogChecks.VerifyExtension(oldHead, newHead, proof, key));
}

// The monitoring loop of a careful client, run once: remember the last tree head, and only ever
// move forward to a head the log can prove extends it.
static async Task<int> Follow(Args a)
{
    var baseUrl = new Uri(a.Required("log").TrimEnd('/') + "/");
    if (baseUrl.Scheme is not ("http" or "https"))
    {
        throw new UsageException("--log must be an http or https URL");
    }
    var statePath = a.Required("state");
    string stateFullPath;
    try
    {
        stateFullPath = Files.ResolveFilePath(statePath);
    }
    catch (ArgumentException)
    {
        throw new UsageException("--state must be a file path");
    }
    var key = Files.ReadPublicKey(a.Required("key"));

    var lockTimeout = TimeSpan.FromSeconds(60);
    var httpTimeout = TimeSpan.FromSeconds(10);

    // Overlapping runs (a slow cron job and the next one) take turns, so neither can verify against
    // a head the other has already moved past and then save an older one over it.
    using var stateLock = await Files.LockAsync(stateFullPath + ".lock", lockTimeout);

    using var http = new HttpClient { BaseAddress = baseUrl, Timeout = httpTimeout };
    var latest = await http.GetFromJsonAsync<SignedTreeHead>("sth", DeedLogJson.Options)
        ?? throw new JsonException("log returned an empty tree head");

    // Check signatures before asking the log for anything else, so a forged head is reported as a
    // failed check rather than whatever error the proof request runs into.
    if (!latest.HasValidSignature(key))
    {
        return Report(CheckResult.Fail("the log's tree head signature is not valid for this public key"));
    }

    if (!File.Exists(statePath))
    {
        Files.WriteJson(statePath, latest);
        return Report(CheckResult.Pass($"no saved tree head yet, now trusting size {latest.TreeSize} and saved it to {statePath}"));
    }

    var trusted = Files.ReadJson<SignedTreeHead>(statePath);
    if (!trusted.HasValidSignature(key))
    {
        return Report(CheckResult.Fail($"the saved tree head in {statePath} is not signed by this public key"));
    }

    ConsistencyProof? proof = null;
    if (latest.TreeSize > trusted.TreeSize)
    {
        proof = await http.GetFromJsonAsync<ConsistencyProof>(
            $"proof/consistency?from={trusted.TreeSize}&to={latest.TreeSize}", DeedLogJson.Options);
    }

    var result = LogChecks.VerifyExtension(trusted, latest, proof, key);
    if (result.Ok)
    {
        Files.WriteJson(statePath, latest);
    }
    else
    {
        result = result with { Message = $"{result.Message}. Keeping the saved tree head of size {trusted.TreeSize}" };
    }
    return Report(result);
}

static int Hash(Args a)
{
    var path = a.Positional(0, "file");
    Console.WriteLine(Hex.Encode(Files.Sha256(path)));
    return ExitOk;
}

static int Report(CheckResult result)
{
    if (result.Ok)
    {
        Console.WriteLine($"OK: {result.Message}");
        return ExitOk;
    }
    Console.WriteLine($"FAIL: {result.Message}");
    return ExitFailed;
}
