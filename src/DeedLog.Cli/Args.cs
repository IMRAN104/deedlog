using System.Text.Json;
using DeedLog.Core;

namespace DeedLog.Cli;

internal sealed class UsageException(string message) : Exception(message);

internal sealed class Args
{
    private readonly List<string> _positional = [];
    private readonly Dictionary<string, string> _flags = new(StringComparer.Ordinal);

    public static Args Parse(IEnumerable<string> raw)
    {
        var args = new Args();
        using var e = raw.GetEnumerator();
        while (e.MoveNext())
        {
            var current = e.Current;
            if (current.StartsWith("--", StringComparison.Ordinal))
            {
                if (!e.MoveNext())
                {
                    throw new UsageException($"{current} needs a value");
                }
                args._flags[current[2..]] = e.Current;
            }
            else
            {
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
    public static T ReadJson<T>(string path)
    {
        var value = JsonSerializer.Deserialize<T>(File.ReadAllText(path), DeedLogJson.Options);
        return value ?? throw new JsonException($"{path} is empty");
    }

    public static void WriteJson<T>(string path, T value) =>
        File.WriteAllText(path, JsonSerializer.Serialize(value, DeedLogJson.Options) + "\n");

    public static byte[] ReadPublicKey(string path)
    {
        var text = File.ReadAllText(path).Trim();
        if (text.StartsWith('{'))
        {
            using var json = JsonDocument.Parse(text);
            text = json.RootElement.GetProperty("publicKey").GetString()
                ?? throw new FormatException($"{path} has no publicKey");
        }

        var key = Convert.FromBase64String(text);
        if (key.Length != 32)
        {
            throw new FormatException($"{path} does not hold a 32 byte Ed25519 public key");
        }
        return key;
    }
}
