using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace EncClicent.Agent.Native;

/// <summary>
/// B21 file identity: a file rule is kept on the NTFS FileId, not just the
/// path, so an in-box rename can update the path instead of losing the rule.
/// FileId is stable within a volume across renames/moves; a delete/recreate
/// or a copy produces a different FileId.
/// </summary>
internal static class FileIdentity
{
    private const uint GenericRead = 0x80000000;
    private const uint FileReadAttributes = 0x00000080;
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint FileShareDelete = 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint VolumeNameDos = 0;
    private const int FileIdType = 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ID_DESCRIPTOR
    {
        public uint dwSize;
        public int Type;
        public ulong FileId;
        public ulong Reserved;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle file,
        out BY_HANDLE_FILE_INFORMATION information);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumeInformationW(
        string rootPathName,
        StringBuilder? volumeNameBuffer,
        int volumeNameSize,
        out uint volumeSerialNumber,
        out uint maximumComponentLength,
        out uint fileSystemFlags,
        StringBuilder? fileSystemNameBuffer,
        int fileSystemNameSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle OpenFileById(
        SafeFileHandle volumeHint,
        ref FILE_ID_DESCRIPTOR fileId,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint flagsAndAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle file,
        StringBuilder path,
        uint pathLength,
        uint flags);

    /// <summary>Reads the volume serial and 64-bit NTFS file index for a path.</summary>
    public static bool TryGet(string path, out ulong volumeSerial, out ulong fileId)
    {
        volumeSerial = 0;
        fileId = 0;

        try
        {
            using var handle = CreateFileW(
                path,
                FileReadAttributes,
                FileShareRead | FileShareWrite | FileShareDelete,
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics,
                IntPtr.Zero);

            if (handle.IsInvalid || !GetFileInformationByHandle(handle, out var info))
            {
                return false;
            }

            volumeSerial = info.VolumeSerialNumber;
            fileId = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
            return fileId != 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Resolves the current DOS path for a FileId on the same volume. This is
    /// what makes an in-box rename keep the rule: the old path no longer exists,
    /// but the FileId still opens and reports the new path.
    /// </summary>
    public static bool TryGetCurrentPath(ulong volumeSerial, ulong fileId, out string path)
    {
        path = "";

        if (fileId == 0)
        {
            return false;
        }

        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.DriveType is DriveType.NoRootDirectory or DriveType.Unknown)
            {
                continue;
            }

            try
            {
                var root = drive.RootDirectory.FullName;
                if (!GetVolumeInformationW(root, null, 0, out var serial, out _, out _, null, 0) ||
                    serial != volumeSerial)
                {
                    continue;
                }

                var volumePath = @"\\.\" + drive.Name.TrimEnd('\\');
                using var volume = CreateFileW(
                    volumePath,
                    GenericRead,
                    FileShareRead | FileShareWrite,
                    IntPtr.Zero,
                    OpenExisting,
                    0,
                    IntPtr.Zero);

                if (volume.IsInvalid)
                {
                    continue;
                }

                var descriptor = new FILE_ID_DESCRIPTOR
                {
                    dwSize = (uint)Marshal.SizeOf<FILE_ID_DESCRIPTOR>(),
                    Type = FileIdType,
                    FileId = fileId,
                };

                using var file = OpenFileById(
                    volume,
                    ref descriptor,
                    FileReadAttributes,
                    FileShareRead | FileShareWrite | FileShareDelete,
                    IntPtr.Zero,
                    FileFlagBackupSemantics);

                if (file.IsInvalid)
                {
                    continue;
                }

                var buffer = new StringBuilder(1024);
                var length = GetFinalPathNameByHandleW(file, buffer, (uint)buffer.Capacity, VolumeNameDos);

                if (length == 0 || length >= buffer.Capacity)
                {
                    continue;
                }

                var result = buffer.ToString();
                if (result.StartsWith(@"\\?\", StringComparison.Ordinal))
                {
                    result = result[4..];
                }

                path = result;
                return true;
            }
            catch
            {
                // try the next volume
            }
        }

        return false;
    }
}
