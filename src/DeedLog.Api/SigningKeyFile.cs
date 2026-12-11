using DeedLog.Core;

namespace DeedLog.Api;

public static class SigningKeyFile
{
    /// <summary>Loads the Ed25519 key from disk, or creates one on first start.</summary>
    public static TreeHeadSigner LoadOrCreate(string path, ILogger logger)
    {
        if (File.Exists(path))
        {
            var raw = Convert.FromBase64String(File.ReadAllText(path).Trim());
            return TreeHeadSigner.FromPrivateKey(raw);
        }

        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var signer = TreeHeadSigner.Generate();
        File.WriteAllText(path, Convert.ToBase64String(signer.ExportPrivateKey()) + "\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        logger.LogWarning("no signing key at {Path}, generated a new one", path);
        return signer;
    }
}
