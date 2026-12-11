using System.Text.Json;
using System.Text.Json.Serialization;

namespace DeedLog.Core;

public static class Hex
{
    public static string Encode(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    public static byte[] Decode(string hex) => Convert.FromHexString(hex);

    public static bool TryDecodeHash(string? hex, out byte[] hash)
    {
        hash = [];
        if (hex is null || hex.Length != MerkleHash.Size * 2)
        {
            return false;
        }
        try
        {
            hash = Convert.FromHexString(hex);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

// Hashes go over the wire as lowercase hex so they can be compared by eye with sha256sum output.
public sealed class HexBytesConverter : JsonConverter<byte[]>
{
    public override byte[] Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException($"expected a hex string, got {reader.TokenType}");
        }
        var text = reader.GetString()!;
        try
        {
            return Hex.Decode(text);
        }
        catch (FormatException)
        {
            throw new JsonException($"'{text}' is not valid hex");
        }
    }

    public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Hex.Encode(value));
}

public sealed class HexListConverter : JsonConverter<IReadOnlyList<byte[]>>
{
    private static readonly HexBytesConverter Item = new();

    public override IReadOnlyList<byte[]> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            throw new JsonException("expected an array of hex strings");
        }

        var list = new List<byte[]>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            list.Add(Item.Read(ref reader, typeof(byte[]), options));
        }
        return list;
    }

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<byte[]> value, JsonSerializerOptions options)
    {
        writer.WriteStartArray();
        foreach (var item in value)
        {
            writer.WriteStringValue(Hex.Encode(item));
        }
        writer.WriteEndArray();
    }
}

public static class DeedLogJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };
}
