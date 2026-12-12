using System.Runtime.Versioning;
using DeedLog.Api;
using DeedLog.Core;
using Microsoft.Extensions.Logging;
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

        var emptyKey = Path.Combine(_dir, "empty.key");
        File.WriteAllText(emptyKey, "");
        Assert.Throws<FormatException>(() => SigningKeyFile.LoadOrCreate(emptyKey, NullLogger.Instance));
    }

    [UnixOnlyFact]
    [UnsupportedOSPlatform("windows")]
    public void LoadOrCreate_warns_and_tightens_loose_permissions_on_load()
    {
        Directory.CreateDirectory(_dir);
        var keyPath = Path.Combine(_dir, "loose.key");
        using var original = TreeHeadSigner.Generate();
        File.WriteAllText(keyPath, Convert.ToBase64String(original.ExportPrivateKey()) + "\n");
        File.SetUnixFileMode(keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

        var logger = new RecordingLogger();
        using var loaded = SigningKeyFile.LoadOrCreate(keyPath, logger);

        Assert.Equal(original.PublicKey, loaded.PublicKey);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(keyPath));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning);
    }

    [Fact]
    public async Task LoadOrCreate_concurrent_first_starts_all_load_the_same_key()
    {
        for (var round = 0; round < 5; round++)
        {
            var roundDir = Path.Combine(_dir, $"race-{round}");
            var keyPath = Path.Combine(roundDir, "log.key");
            using var barrier = new Barrier(8);

            var tasks = Enumerable.Range(0, 8)
                .Select(_ => Task.Run(() =>
                {
                    barrier.SignalAndWait();
                    using var signer = SigningKeyFile.LoadOrCreate(keyPath, NullLogger.Instance);
                    return (signer.PublicKey, Private: signer.ExportPrivateKey());
                }))
                .ToArray();

            var results = await Task.WhenAll(tasks);

            var expected = results[0];
            Assert.All(results, r =>
            {
                Assert.Equal(expected.PublicKey, r.PublicKey);
                Assert.Equal(expected.Private, r.Private);
            });
            Assert.Single(Directory.GetFiles(roundDir));
        }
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

    [UnixOnlyFact]
    public void LoadOrCreate_fails_closed_when_link_fails_with_non_eexist_error()
    {
        var keyPath = Path.Combine(_dir, "log.key");

        var error = Assert.Throws<IOException>(() =>
            SigningKeyFile.LoadOrCreate(keyPath, NullLogger.Instance, (string _, string _, out int errno, out string message) =>
            {
                errno = 95;
                message = "Operation not supported";
                return -1;
            }));

        Assert.Contains("errno 95", error.Message);
        Assert.False(File.Exists(keyPath));
        Assert.Empty(Directory.GetFiles(_dir));
    }

    [UnixOnlyFact]
    [UnsupportedOSPlatform("windows")]
    public void LoadOrCreate_loads_winner_when_link_fails_with_eexist()
    {
        var keyPath = Path.Combine(_dir, "log.key");
        using var winner = TreeHeadSigner.Generate();

        using var loaded = SigningKeyFile.LoadOrCreate(keyPath, NullLogger.Instance, (string _, string newPath, out int errno, out string message) =>
        {
            File.WriteAllText(newPath, Convert.ToBase64String(winner.ExportPrivateKey()) + "\n");
            File.SetUnixFileMode(newPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            errno = 17;
            message = "File exists";
            return -1;
        });

        Assert.Equal(winner.PublicKey, loaded.PublicKey);
        Assert.Equal(winner.ExportPrivateKey(), loaded.ExportPrivateKey());
        Assert.Single(Directory.GetFiles(_dir));
    }

    [UnixOnlyFact]
    public void LoadOrCreate_throws_when_link_hits_eexist_directory()
    {
        var keyPath = Path.Combine(_dir, "log.key");

        var error = Assert.Throws<IOException>(() =>
            SigningKeyFile.LoadOrCreate(keyPath, NullLogger.Instance, (string _, string newPath, out int errno, out string message) =>
            {
                Directory.CreateDirectory(newPath);
                errno = 17;
                message = "File exists";
                return -1;
            }));

        Assert.Contains("is a directory", error.Message);
        Assert.Empty(Directory.GetFiles(_dir));
    }

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private sealed class RecordingLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }
}
