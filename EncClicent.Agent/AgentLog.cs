using System.Text;

namespace EncClicent.Agent;

/// <summary>
/// Agent 自己的运行日志（agent.log）。与审计分开：日志是给开发者排障的
/// 自由文本，审计是 append-only + 哈希链的合规数据，两者不能混写。
/// 每行都 Flush：验收脚本会 kill 掉控制台实例，进程被强杀时缓冲区里的
/// 最后几行最可能就是失败原因，不能丢。
/// </summary>
internal sealed class AgentLog : IDisposable
{
    private readonly object _gate = new();
    private readonly StreamWriter? _writer;
    private readonly FileStream? _stream;
    private bool _disposed;

    public AgentLog(string filePath, bool echoToConsole)
    {
        FilePath = filePath;
        EchoToConsole = echoToConsole;

        var directory = Path.GetDirectoryName(filePath);

        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        try
        {
            _stream = new FileStream(filePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            _writer = new StreamWriter(_stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            {
                AutoFlush = true,
            };
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // 日志文件打不开不是致命错误（数据目录本身已做过写入探测），
            // 但要在控制台提示一声，否则后面什么都看不到。
            Console.Error.WriteLine($"警告：无法打开日志文件 {filePath}：{exception.Message}");
            _writer = null;
        }
    }

    /// <summary>日志文件完整路径。</summary>
    public string FilePath { get; }

    /// <summary>是否同时输出到控制台（控制台模式 / 自测为 true）。</summary>
    public bool EchoToConsole { get; set; }

    public void Info(string message) => Write("INFO ", message);

    public void Warn(string message) => Write("WARN ", message);

    public void Error(string message, Exception? exception = null)
    {
        var text = exception is null
            ? message
            : $"{message} | {exception.GetType().Name}: {exception.Message}";

        Write("ERROR", text);
    }

    private void Write(string level, string message)
    {
        var line = string.Create(
            System.Globalization.CultureInfo.InvariantCulture,
            $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff} [{level}] {message}");

        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                _writer?.WriteLine(line);
                // StreamWriter.AutoFlush 只把字符缓冲推到 FileStream；FileStream 还有一层
                // 用户态缓冲。验收脚本会直接 Kill 进程，不 Flush 的话最后几行（往往正是
                // 失败原因）不会出现在 agent.log 里。
                _stream?.Flush();
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                // 日志写失败不能反向影响业务；已经尽力了。
            }

            // 从 VM 测试包启动时，再镜像一份到 <包>\log\agent.log，用户不用去
            // %ProgramData% 找日志；不是包布局时 PackageLog 自动跳过。
            PackageLog.WriteRaw("agent.log", line);

            if (EchoToConsole)
            {
                Console.WriteLine(line);
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;

            try
            {
                _writer?.Flush();
                _writer?.Dispose();
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                // 退出阶段忽略。
            }
        }
    }
}
