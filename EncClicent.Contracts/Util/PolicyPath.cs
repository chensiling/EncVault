using System.Runtime.InteropServices;
using System.Text;

namespace EncClicent.Contracts.Util;

/// <summary>
/// DOS 路径 ↔ NT 设备路径的转换（Doc 12.13 / 驱动策略格式）。
///
/// 驱动比较的是 FLT_FILE_NAME_NORMALIZED 与 ProcessImageFileName，两者都是
/// "\Device\HarddiskVolumeN\..."；人在 UI 里输入的是 "C:\..."。转换和
/// tools\dev-filter.ps1 的 ConvertTo-DevicePath 必须给出同样的结果，否则
/// 客户端写出的策略对驱动来说指向别处。
/// </summary>
public static class PolicyPath
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string deviceName, StringBuilder targetPath, uint maxLength);

    /// <summary>是否为 NT 设备路径。</summary>
    public static bool IsDevicePath(string path) =>
        !string.IsNullOrEmpty(path) &&
        (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) ||
         path.StartsWith(@"\\?\", StringComparison.Ordinal));

    /// <summary>
    /// 把 DOS 路径（C:\...）、\Device\... 路径或 \\?\C:\... 路径转成驱动用的
    /// 设备路径。卷不存在/路径格式不认识时抛 <see cref="ArgumentException"/>。
    /// </summary>
    public static string ToDevicePath(string path)
    {
        if (!TryToDevicePath(path, out var devicePath, out var error))
        {
            throw new ArgumentException(error, nameof(path));
        }

        return devicePath;
    }

    /// <summary>尽力转换；不支持/卷不存在时返回 false 并给出中文原因。</summary>
    public static bool TryToDevicePath(string? path, out string devicePath, out string error)
    {
        devicePath = "";
        error = "";

        if (string.IsNullOrWhiteSpace(path))
        {
            error = "路径为空";
            return false;
        }

        var value = path.Trim();

        if (value.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            value = value[4..];
        }

        if (value.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            devicePath = value.TrimEnd('\\');
            return true;
        }

        if (value.StartsWith(@"\\", StringComparison.Ordinal))
        {
            error = "暂不支持 UNC 网络路径，请使用本地驱动器路径（例如 C:\\testbox）";
            return false;
        }

        if (value.Length < 2 || value[1] != ':' || !char.IsLetter(value[0]))
        {
            error = $"路径必须是 X:\\... 的 DOS 路径或 \\Device\\... 的 NT 路径：{path}";
            return false;
        }

        var drive = char.ToUpperInvariant(value[0]) + ":";
        var rest = value.Length > 2 ? value[2..].TrimEnd('\\') : "";
        var target = new StringBuilder(1024);

        if (QueryDosDeviceW(drive, target, (uint)target.Capacity) == 0)
        {
            error = $"驱动器 {drive} 不存在或无法解析（Win32 错误 {Marshal.GetLastWin32Error()}）";
            return false;
        }

        devicePath = target.ToString().TrimEnd('\\') + rest;
        return true;
    }

    /// <summary>
    /// 设备路径反查 DOS 路径（界面展示用）。找不到映射时返回 null，调用方
    /// 应原样显示设备路径而不是伪造一个 C:\。
    /// </summary>
    public static string? TryToDosPath(string? devicePath)
    {
        if (string.IsNullOrWhiteSpace(devicePath))
        {
            return null;
        }

        var value = devicePath.Trim();

        if (value.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            value = value[4..];
        }

        if (!value.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            return value;
        }

        for (var letter = 'A'; letter <= 'Z'; letter++)
        {
            var drive = letter + ":";
            var target = new StringBuilder(1024);

            if (QueryDosDeviceW(drive, target, (uint)target.Capacity) == 0)
            {
                continue;
            }

            var prefix = target.ToString().TrimEnd('\\');

            if (prefix.Length == 0)
            {
                continue;
            }

            if (value.Equals(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return drive + "\\";
            }

            if (value.StartsWith(prefix + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return drive + value[prefix.Length..];
            }
        }

        return null;
    }

    /// <summary>把用户输入的 DOS 路径规整成绝对路径（不要求存在）。</summary>
    public static string NormalizeDosPath(string path)
    {
        var value = path.Trim();

        if (value.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            value = value[4..];
        }

        if (value.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            return value.TrimEnd('\\');
        }

        try
        {
            return Path.GetFullPath(value).TrimEnd('\\');
        }
        catch
        {
            return value.TrimEnd('\\');
        }
    }
}
