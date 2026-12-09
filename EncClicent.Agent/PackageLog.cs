using System.Text;

namespace EncClicent.Agent;

/// <summary>
/// 把排障日志同时写进 VM 测试包的 <c>log\</c> 目录。用户要求的"打包里有 log 目录，
/// 就把驱动/驱动加载日志打进去"：Agent 运行在 <c>&lt;包&gt;\agent</c>，向上找到包含
/// <c>agent\</c> + <c>ui\</c> + <c>driver\</c> 的包根，所有诊断行同时写
/// <c>&lt;包&gt;\log\agent.log</c> / <c>driver-load.log</c> / <c>encservice.log</c>。
///
/// 包目录不可写（例如 Program Files）或不是从包启动时静默跳过；数据目录里的正式日志
/// 仍然照常写。日志失败绝不能影响驱动/密钥服务动作。
/// </summary>
internal static class PackageLog
{
    private static readonly object Gate = new();
    private static readonly string? DirectoryPath = TryResolveDirectory();

    /// <summary>包内 log 目录；不是从包启动时为 null。</summary>
    public static string? Directory => DirectoryPath;

    /// <summary>把一行诊断追加到包内指定日志文件；失败静默（不能影响业务）。</summary>
    public static void Write(string fileName, string message)
    {
        var directory = DirectoryPath;
        if (directory is null)
        {
            return;
        }

        try
        {
            lock (Gate)
            {
                File.AppendAllText(
                    Path.Combine(directory, fileName),
                    $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff} {message}{Environment.NewLine}",
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // 包目录只读/被占用时忽略；正式日志仍在数据目录。
        }
    }

    /// <summary>追加一行已经带时间戳的原文（AgentLog 镜像用，避免重复时间戳）。</summary>
    public static void WriteRaw(string fileName, string line)
    {
        var directory = DirectoryPath;
        if (directory is null)
        {
            return;
        }

        try
        {
            lock (Gate)
            {
                File.AppendAllText(
                    Path.Combine(directory, fileName),
                    line + Environment.NewLine,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // 同上：包目录不可写时忽略。
        }
    }
    /// <summary>写一条带分隔标题的诊断段，便于人工阅读。</summary>
    public static void Section(string fileName, string title)
    {
        Write(fileName, "------------------------------------------------------------");
        Write(fileName, title);
    }

    /// <summary>从当前可执行目录向上找 VM 测试包根（agent + ui + driver 同级的目录）。</summary>
    private static string? TryResolveDirectory()
    {
        try
        {
            var directory = new DirectoryInfo(AppContext.BaseDirectory);

            for (var depth = 0; depth < 6 && directory is not null; depth++, directory = directory.Parent)
            {
                var isPackage = File.Exists(Path.Combine(directory.FullName, "agent", "EncClicent.Agent.exe"))
                                || File.Exists(Path.Combine(directory.FullName, "ui", "EncClicent.exe"));
                var hasMarker = System.IO.Directory.Exists(Path.Combine(directory.FullName, "driver"))
                                || System.IO.Directory.Exists(Path.Combine(directory.FullName, "tools"));

                if (isPackage && hasMarker)
                {
                    var logDirectory = Path.Combine(directory.FullName, "log");
                    System.IO.Directory.CreateDirectory(logDirectory);
                    return logDirectory;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // 不是包布局或不可写：返回 null。
        }

        return null;
    }
}
