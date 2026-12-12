using DeedLog.Api;
using Microsoft.Extensions.Logging.Abstractions;

namespace DeedLog.Tests;

public sealed class SigningKeyFileTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "deedlog-key-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void LoadOrCreate_generates_a_key_and_reloads_the_same_one()
    {
        var keyPath = Path.Combine(_dir, "nested", "log.key");

        using var created = SigningKeyFile.LoadOrCreate(keyPath, NullLogger.Instance);
        using var reloaded = SigningKeyFile.LoadOrCreate(keyPath, NullLogger.Instance);

        Assert.True(File.Exists(keyPath));
        Assert.Equal(created.PublicKey, reloaded.PublicKey);
        Assert.Equal(created.ExportPrivateKey(), reloaded.ExportPrivateKey());
    }

    [Fact]
    public void LoadOrCreate_rejects_corrupt_and_short_key_files()
    {
        Directory.CreateDirectory(_dir);

        var badBase64 = Path.Combine(_dir, "bad-base64.key");
        File.WriteAllText(badBase64, "not valid base64!!!");
        Assert.Throws<FormatException>(() => SigningKeyFile.LoadOrCreate(badBase64, NullLogger.Instance));

        var shortKey = Path.Combine(_dir, "short.key");
        File.WriteAllText(shortKey, Convert.ToBase64String(new byte[16]) + "\n");
        Assert.Throws<FormatException>(() => SigningKeyFile.LoadOrCreate(shortKey, NullLogger.Instance));
    }

    [Fact]
    public void LoadOrCreate_throws_when_key_path_is_a_directory()
    {
        var existingDir = Path.Combine(_dir, "already-a-dir");
        Directory.CreateDirectory(existingDir);

        var error = Record.Exception(() => SigningKeyFile.LoadOrCreate(existingDir, NullLogger.Instance));

        Assert.NotNull(error);
        Assert.True(
            error is IOException or UnauthorizedAccessException,
            $"expected IOException or UnauthorizedAccessException, got {error.GetType().Name}");
    }

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }
}
