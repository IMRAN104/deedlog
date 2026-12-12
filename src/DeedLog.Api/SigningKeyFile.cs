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
        try
        {
            // Create the file owner-only from the start, so the key is never readable by anyone else,
            // and fail rather than overwrite a key that appeared in the meantime.
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }
            using (var writer = new StreamWriter(path, options))
            {
                writer.Write(Convert.ToBase64String(signer.ExportPrivateKey()) + "\n");
            }

            logger.LogWarning("no signing key at {Path}, generated a new one", path);
            return signer;
        }
        catch
        {
            signer.Dispose();
            throw;
        }
    }
}
