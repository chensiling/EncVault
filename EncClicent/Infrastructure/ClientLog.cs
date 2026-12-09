using System.IO;
using System.Text;

namespace EncClicent.Infrastructure;

/// <summary>
/// 客户端本地日志：只记录保护生命周期（激活/停用）等“退出后需要回看”的事件。
/// 写不进去也不能影响界面（日志是兜底，不是业务路径），所以所有 IO 都吞异常。
/// 位置：%LOCALAPPDATA%\EncVault\Client\ui.log（UI 无管理员权限，不能写 ProgramData）。
/// </summary>
public static class ClientLog
{
    private static readonly object Gate = new();
    private static readonly string? PackageLogPath = TryResolvePackageLogDirectory();

    /// <summary>日志目录。</summary>
    public static string LogDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "EncVault", "Client");

    /// <summary>日志文件完整路径（界面“客户端信息”区可展示）。</summary>
    public static string LogFilePath => Path.Combine(LogDirectory, "ui.log");

    /// <summary>VM 测试包内的 log 目录；不是从包启动时为 null。</summary>
    public static string? PackageLogDirectory => PackageLogPath;

    /// <summary>写一行日志。<paramref name="area"/> 是分类（如 protection / lifecycle）。</summary>
    public static void Write(string area, string message)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(LogDirectory);
                var line = string.Format(
                    "[{0:yyyy-MM-dd HH:mm:ss.fff}] [{1}] {2}{3}",
                    DateTimeOffset.Now,
                    area,
                    message,
                    Environment.NewLine);

                File.AppendAllText(LogFilePath, line, new UTF8Encoding(false));

                if (PackageLogPath is not null)
                {
                    File.AppendAllText(Path.Combine(PackageLogPath, "ui.log"), line, new UTF8Encoding(false));
                }
            }
        }
        catch
        {
            // 日志失败不打扰用户：崩溃日志另有 App.WriteCrashLog 兜底。
        }
    }

    /// <summary>从当前可执行目录向上找 VM 测试包根（ui + agent + driver 同级）。</summary>
    private static string? TryResolvePackageLogDirectory()
    {
        try
        {
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            for (var depth = 0; depth < 6 && directory is not null; depth++, directory = directory.Parent)
            {
                var hasUi = File.Exists(Path.Combine(directory.FullName, "ui", "EncClicent.exe"));
                var hasAgent = File.Exists(Path.Combine(directory.FullName, "agent", "EncClicent.Agent.exe"));
                var hasMarker = Directory.Exists(Path.Combine(directory.FullName, "driver"))
                                || Directory.Exists(Path.Combine(directory.FullName, "tools"));

                if ((hasUi || hasAgent) && hasMarker)
                {
                    var logDirectory = Path.Combine(directory.FullName, "log");
                    Directory.CreateDirectory(logDirectory);
                    return logDirectory;
                }
            }
        }
        catch
        {
            // 不是包布局/不可写：只用 %LOCALAPPDATA% 日志。
        }

        return null;
    }

    /// <summary>记录保护生命周期事件。</summary>
    public static void WriteProtection(string message) => Write("protection", message);
}
