using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using DeedLog.Core;

namespace DeedLog.Cli;

internal sealed class UsageException(string message) : Exception(message);

internal sealed class HelpRequested : Exception;

internal sealed class Args
{
    private readonly List<string> _positional = [];
    private readonly Dictionary<string, string> _flags = new(StringComparer.Ordinal);

    /// <summary>
    /// Parses the arguments after the command. Anything not listed is an error: a mistyped flag
    /// such as --doc must not quietly turn a document check into a pass.
    /// </summary>
    public static Args Parse(IEnumerable<string> raw, int positionals, params string[] flags)
    {
        var args = new Args();
        using var e = raw.GetEnumerator();
        while (e.MoveNext())
        {
            var current = e.Current;
            if (current is "-h" or "--help")
            {
                throw new HelpRequested();
            }
            if (current.StartsWith("--", StringComparison.Ordinal))
            {
                var name = current[2..];
                if (!flags.Contains(name, StringComparer.Ordinal))
                {
                    throw new UsageException($"unknown option {current}");
                }
                if (args._flags.ContainsKey(name))
                {
                    throw new UsageException($"{current} given more than once");
                }
                if (!e.MoveNext() || e.Current.StartsWith("--", StringComparison.Ordinal))
                {
                    throw new UsageException($"{current} needs a value");
                }
                args._flags[name] = e.Current;
            }
            else if (current.Length > 1 && current.StartsWith('-'))
            {
                throw new UsageException($"unknown option {current}");
            }
            else
            {
                if (args._positional.Count == positionals)
                {
                    throw new UsageException($"unexpected argument '{current}'");
                }
                args._positional.Add(current);
            }
        }
        return args;
    }

    public string Positional(int index, string name) =>
        index < _positional.Count ? _positional[index] : throw new UsageException($"missing <{name}>");

    public string Required(string flag) =>
        _flags.TryGetValue(flag, out var value) ? value : throw new UsageException($"missing --{flag}");

    public string? Optional(string flag) => _flags.GetValueOrDefault(flag);
}

internal static class Files
{
    private const int Ed25519PublicKeySize = 32;
    private static readonly TimeSpan LockPollDelay = TimeSpan.FromMilliseconds(100);

    public static T ReadJson<T>(string path)
    {
        var value = JsonSerializer.Deserialize<T>(File.ReadAllText(path), DeedLogJson.Options);
        return value ?? throw new JsonException($"{path} is empty");
    }

    public static string ResolveFilePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("file path must not be empty");
        }

        if (Path.EndsInDirectorySeparator(path) || Path.GetFileName(path) is "" or "." or "..")
        {
            throw new ArgumentException($"'{path}' is not a file path");
        }

        var full = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(full);
        var fileName = Path.GetFileName(full);
        if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(fileName) || Directory.Exists(full))
        {
            throw new ArgumentException($"'{path}' is not a file path");
        }

        return full;
    }

    // Written to a unique temporary file and renamed over the old one, so a process crash part way
    // through never leaves a truncated tree head behind (not fsynced against power loss).
    public static void WriteJson<T>(string path, T value)
    {
        var full = ResolveFilePath(path);
        var directory = Path.GetDirectoryName(full)!;
        Directory.CreateDirectory(directory);
        var temp = $"{full}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(stream))
            {
                writer.Write(JsonSerializer.Serialize(value, DeedLogJson.Options) + "\n");
            }
            File.Move(temp, full, overwrite: true);
        }
        catch
        {
            if (File.Exists(temp))
            {
                try
                {
                    File.Delete(temp);
                }
                catch (IOException)
                {
                }
            }
            throw;
        }
    }

    // An exclusive handle on a side file. The state file itself is replaced by a rename, so a lock
    // on it would not cover the next run's read.
    public static async Task<FileStream> LockAsync(string path, TimeSpan timeout)
    {
        var full = ResolveFilePath(path);
        var directory = Path.GetDirectoryName(full)!;
        Directory.CreateDirectory(directory);
        var started = Stopwatch.GetTimestamp();
        while (true)
        {
            try
            {
                return new FileStream(full, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (Stopwatch.GetElapsedTime(started) < timeout)
            {
                await Task.Delay(LockPollDelay);
            }
            catch (IOException)
            {
                throw new IOException($"{full} is still held by another run after {timeout.TotalSeconds:0} seconds");
            }
        }
    }

    public static byte[] Sha256(string path)
    {
        using var stream = File.OpenRead(path);
        return SHA256.HashData(stream);
    }

    public static byte[] ReadPublicKey(string path)
    {
        var text = File.ReadAllText(path).Trim();
        if (text.StartsWith('{'))
        {
            using var json = JsonDocument.Parse(text);
            if (json.RootElement.ValueKind != JsonValueKind.Object
                || !json.RootElement.TryGetProperty("publicKey", out var property)
                || property.ValueKind != JsonValueKind.String)
            {
                throw new FormatException($"{path} has no publicKey string");
            }
            if (json.RootElement.TryGetProperty("algorithm", out var algorithm)
                && (algorithm.ValueKind != JsonValueKind.String
                    || !string.Equals(algorithm.GetString(), TreeHeadSigner.AlgorithmName, StringComparison.Ordinal)))
            {
                throw new FormatException($"{path} specifies unsupported algorithm; expected {TreeHeadSigner.AlgorithmName}");
            }
            text = property.GetString()!;
        }

        var key = Convert.FromBase64String(text);
        if (key.Length != Ed25519PublicKeySize)
        {
            throw new FormatException($"{path} does not hold a {Ed25519PublicKeySize} byte {TreeHeadSigner.AlgorithmName} public key");
        }
        return key;
    }
}
