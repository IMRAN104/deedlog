using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using DeedLog.Core;

namespace DeedLog.Api;

public static class SigningKeyFile
{
    private const int EExist = 17;
    private const UnixFileMode OwnerReadWrite = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode GroupOrOther =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    internal delegate int UnixLinkDelegate(string oldPath, string newPath, out int errno, out string errorMessage);

    /// <summary>Loads the Ed25519 key from disk, or creates one on first start.</summary>
    public static TreeHeadSigner LoadOrCreate(string path, ILogger logger) =>
        LoadOrCreate(path, logger, UnixLink);

    internal static TreeHeadSigner LoadOrCreate(string path, ILogger logger, UnixLinkDelegate unixLink)
    {
        if (File.Exists(path))
        {
            return Load(path, logger);
        }
        if (Directory.Exists(path))
        {
            throw new IOException($"signing key path '{path}' is a directory");
        }

        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempPath = Path.Combine(directory ?? ".", $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        var signer = TreeHeadSigner.Generate();
        try
        {
            // Write to a sibling temp file with owner-only permissions first so a crash mid-write
            // never leaves a truncated key at the final path, then publish without overwriting.
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = OwnerReadWrite;
            }
            using (var writer = new StreamWriter(tempPath, options))
            {
                writer.Write(Convert.ToBase64String(signer.ExportPrivateKey()) + "\n");
            }

            if (TryPublishNoOverwrite(tempPath, fullPath, unixLink))
            {
                logger.LogWarning("no signing key at {Path}, generated a new one", path);
                return signer;
            }

            signer.Dispose();
            return Load(path, logger);
        }
        catch
        {
            signer.Dispose();
            throw;
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    private static TreeHeadSigner Load(string path, ILogger logger)
    {
        if (!OperatingSystem.IsWindows())
        {
            EnsureOwnerOnly(path, logger);
        }

        var raw = Convert.FromBase64String(File.ReadAllText(path).Trim());
        return TreeHeadSigner.FromPrivateKey(raw);
    }

    [UnsupportedOSPlatform("windows")]
    private static void EnsureOwnerOnly(string path, ILogger logger)
    {
        var mode = File.GetUnixFileMode(path);
        if ((mode & GroupOrOther) != 0)
        {
            logger.LogWarning("signing key at {Path} has loose permissions ({Mode}), tightening to 0600", path, mode);
            File.SetUnixFileMode(path, OwnerReadWrite);
        }
    }

    private static bool TryPublishNoOverwrite(string tempPath, string fullPath, UnixLinkDelegate unixLink)
    {
        if (!OperatingSystem.IsWindows())
        {
            // POSIX link(2) fails atomically with EEXIST if fullPath already exists, closing the
            // TOCTOU overwrite window that File.Move(..., overwrite: false) has on Unix.
            if (unixLink(tempPath, fullPath, out var errno, out var errorMessage) == 0)
            {
                return true;
            }
            if (errno == EExist)
            {
                if (Directory.Exists(fullPath))
                {
                    throw new IOException($"signing key path '{fullPath}' is a directory");
                }
                return false;
            }
            throw new IOException($"could not publish signing key to '{fullPath}': {errorMessage} (errno {errno})");
        }

        try
        {
            File.Move(tempPath, fullPath, overwrite: false);
            return true;
        }
        catch (IOException) when (File.Exists(fullPath))
        {
            return false;
        }
    }

    private static int UnixLink(string oldPath, string newPath, out int errno, out string errorMessage)
    {
        var result = Link(oldPath, newPath);
        if (result == 0)
        {
            errno = 0;
            errorMessage = "";
            return 0;
        }
        errno = Marshal.GetLastPInvokeError();
        errorMessage = Marshal.GetLastPInvokeErrorMessage();
        return result;
    }

    [DllImport("libc", EntryPoint = "link", SetLastError = true)]
    private static extern int Link(string oldPath, string newPath);
}
