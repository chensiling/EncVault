using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using EncClicent.Contracts;
using EncClicent.Contracts.Json;

namespace EncClicent.Agent.Diagnostics;

/// <summary>一次测试会话的结果（Begin/End 共用）。</summary>
internal sealed record TestSessionResult(
    bool Active,
    string SessionDirectory,
    string EtlPath,
    string Message);

/// <summary>
/// 测试模式的驱动 ETL 会话：<c>--test</c> 时由 UI 通过 Agent 管道调用。
///
/// 生命周期：
///   Begin → wpr.exe -start &lt;包&gt;\tools\DrvEncVault.wprp -filemode
///   End   → wpr.exe -stop &lt;包&gt;\log\session-&lt;stamp&gt;\enc-&lt;stamp&gt;.etl
///           然后把包内 log\ 的日志和 %ProgramData%\EncVault 的状态文件复制进会话目录。
///
/// 需要管理员/SYSTEM（WPR 的要求）；Agent 由 UI 以 UAC 拉起或作为服务运行，满足这个条件。
/// 失败必须如实返回给 UI，由 UI 阻止登录（测试模式不录制 ETL 就不能出证据）。
/// </summary>
internal sealed class TestSessionManager
{
    private readonly AgentLog _log;
    private readonly string _dataDirectory;
    private readonly object _sync = new();

    private bool _active;
    private string _sessionId = "";
    private string _sessionDirectory = "";
    private string _etlPath = "";
    private string _wprProfile = "";
    private string _wprOutput = "";
    private DateTimeOffset _startedUtc;

    public TestSessionManager(AgentLog log, string dataDirectory)
    {
        _log = log;
        _dataDirectory = dataDirectory;
    }

    public bool IsActive
    {
        get
        {
            lock (_sync)
            {
                return _active;
            }
        }
    }

    /// <summary>开始录制；失败返回 Active=false 和可读原因（UI 据此阻止登录）。</summary>
    public TestSessionResult Begin()
    {
        lock (_sync)
        {
            if (_active)
            {
                return new TestSessionResult(true, _sessionDirectory, "", "测试 ETL 已在录制中。");
            }

            var packageLog = PackageLog.Directory;
            if (packageLog is null)
            {
                return Fail("测试模式需要从测试包启动：找不到包内 log\\ 目录（请把整个 client-vm-* 包放在本地磁盘运行）。");
            }

            var packageRoot = Path.GetDirectoryName(packageLog);
            if (string.IsNullOrWhiteSpace(packageRoot))
            {
                return Fail("无法解析包根目录。");
            }

            var profile = FindWprProfile(packageRoot);
            if (profile is null)
            {
                return Fail("找不到 DrvEncVault.wprp：请确认包内 tools\\DrvEncVault.wprp 存在。");
            }

            var wpr = Path.Combine(Environment.SystemDirectory, "wpr.exe");
            if (!File.Exists(wpr))
            {
                return Fail("找不到系统自带的 wpr.exe。");
            }

            var id = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            var directory = Path.Combine(packageLog, "session-" + id);

            try
            {
                Directory.CreateDirectory(directory);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return Fail("无法创建证据目录：" + exception.Message);
            }

            var startedUtc = DateTimeOffset.UtcNow;
            var (code, output) = Run(wpr, new[] { "-start", profile, "-filemode" }, 30000);

            if (code != 0)
            {
                TryDeleteEmptyDirectory(directory);
                _log.Warn($"测试 ETL 启动失败（exit {code}）：{output}");
                return Fail($"驱动 ETL 启动失败（wpr exit {code}）：{output}");
            }

            _active = true;
            _sessionId = id;
            _sessionDirectory = directory;
            _etlPath = Path.Combine(directory, "enc-" + id + ".etl");
            _wprProfile = profile;
            _wprOutput = output;
            _startedUtc = startedUtc;

            WriteSessionFile("recording", "");
            _log.Info($"测试 ETL 已开始：profile={profile}；证据目录={directory}");
            return new TestSessionResult(true, directory, "", "驱动 ETL 已开始录制；关闭客户端时写入 log 目录。");
        }
    }

    /// <summary>停止录制并把 ETL + 日志收进会话目录；没有活动会话时是安全的 no-op。</summary>
    public TestSessionResult End()
    {
        lock (_sync)
        {
            if (!_active)
            {
                return new TestSessionResult(false, "", "", "没有正在录制的测试 ETL 会话。");
            }

            var wpr = Path.Combine(Environment.SystemDirectory, "wpr.exe");
            var (code, output) = Run(wpr, new[] { "-stop", _etlPath, "EncVault test session" }, 60000);
            var etlOk = code == 0 && WaitForFile(_etlPath, TimeSpan.FromSeconds(10));

            if (!etlOk)
            {
                _log.Warn($"测试 ETL 停止/落盘失败（exit {code}）：{output}");
            }

            Collect(_etlPath, etlOk, output);
            _active = false;
            _log.Info($"测试 ETL 已结束：etl={_etlPath}；ok={etlOk}；日志目录={_sessionDirectory}");

            return new TestSessionResult(
                false,
                _sessionDirectory,
                etlOk ? _etlPath : "",
                etlOk ? "测试 ETL 已写入 log 目录。" : $"ETL 落盘失败（wpr exit {code}）：{output}");
        }
    }

    private TestSessionResult Fail(string message)
    {
        _log.Warn("测试 ETL：" + message);
        return new TestSessionResult(false, "", "", message);
    }

    private static string? FindWprProfile(string packageRoot)
    {
        var candidates = new[]
        {
            Path.Combine(packageRoot, "tools", "DrvEncVault.wprp"),
            Path.Combine(packageRoot, "driver", "DrvEncVault.wprp"),
            Path.Combine(AppContext.BaseDirectory, "DrvEncVault.wprp"),
        };

        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private static (int Code, string Output) Run(string exe, string[] arguments, int timeoutMilliseconds)
    {
        var output = new StringBuilder();

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = exe,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };

            foreach (var argument in arguments)
            {
                startInfo.ArgumentList.Add(argument);
            }

            using var process = Process.Start(startInfo);
            if (process is null)
            {
                return (-1, "无法启动 " + exe);
            }

            process.OutputDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    output.AppendLine(e.Data);
                }
            };
            process.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    output.AppendLine(e.Data);
                }
            };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            if (!process.WaitForExit(timeoutMilliseconds))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return (-2, "wpr 超时；已输出：" + output.ToString().Trim());
            }

            process.WaitForExit();
            return (process.ExitCode, output.ToString().Trim());
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return (-3, "运行 wpr 失败：" + exception.Message);
        }
    }

    private static bool WaitForFile(string path, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        do
        {
            try
            {
                if (File.Exists(path) && new FileInfo(path).Length > 0)
                {
                    return true;
                }
            }
            catch (IOException)
            {
            }

            Thread.Sleep(250);
        } while (DateTime.UtcNow < deadline);

        return false;
    }

    private static void TryDeleteEmptyDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory) &&
                Directory.GetFileSystemEntries(directory).Length == 0)
            {
                Directory.Delete(directory);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private void Collect(string etlPath, bool etlOk, string wprOutput)
    {
        try
        {
            var packageLog = PackageLog.Directory;
            if (packageLog is not null)
            {
                foreach (var file in Directory.GetFiles(packageLog))
                {
                    if (string.Equals(Path.GetDirectoryName(file), _sessionDirectory, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    TryCopy(file, Path.Combine(_sessionDirectory, Path.GetFileName(file)));
                }
            }

            var programData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EncVault");
            if (Directory.Exists(programData))
            {
                foreach (var name in new[] { "policy.txt", "box-status.json", "events.jsonl", "events.seq" })
                {
                    var source = Path.Combine(programData, name);
                    if (File.Exists(source))
                    {
                        TryCopy(source, Path.Combine(_sessionDirectory, name));
                    }
                }

                foreach (var name in new[] { "agent.config.json", "agent.state.json" })
                {
                    var source = Path.Combine(programData, "client", name);
                    if (File.Exists(source))
                    {
                        TryCopy(source, Path.Combine(_sessionDirectory, name));
                    }
                }
            }

            // 包内 config.json 是这次会话的服务端连接来源，跟证据一起收走。
            try
            {
                var packageRoot = PackageLog.Directory is { } packageLogDirectory
                    ? Path.GetDirectoryName(packageLogDirectory)
                    : null;

                if (!string.IsNullOrWhiteSpace(packageRoot))
                {
                    var uiConfig = Path.Combine(packageRoot, "ui", "config.json");
                    if (File.Exists(uiConfig))
                    {
                        TryCopy(uiConfig, Path.Combine(_sessionDirectory, "ui-config.json"));
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
            {
            }

            WriteSystemInfo(etlPath, etlOk, wprOutput);
            WriteSessionFile("stopped", etlOk ? etlPath : "");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            _log.Warn("收集测试证据失败：" + exception.Message);
        }
    }

    private static void TryCopy(string source, string destination)
    {
        try
        {
            File.Copy(source, destination, overwrite: true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void WriteSystemInfo(string etlPath, bool etlOk, string wprOutput)
    {
        var builder = new StringBuilder();
        builder.AppendLine("EncVault 测试会话");
        builder.AppendLine("testId        : " + _sessionId);
        builder.AppendLine("computer      : " + Environment.MachineName);
        builder.AppendLine("user          : " + Environment.UserName);
        builder.AppendLine("os            : " + RuntimeInformation.OSDescription);
        builder.AppendLine("runtime       : .NET " + Environment.Version);
        builder.AppendLine("agent         : " + ProductInfo.Version);
        builder.AppendLine("dataDirectory : " + _dataDirectory);
        builder.AppendLine("wprProfile    : " + _wprProfile);
        builder.AppendLine("startedUtc    : " + _startedUtc.ToString("O"));
        builder.AppendLine("finishedUtc   : " + DateTimeOffset.UtcNow.ToString("O"));
        builder.AppendLine("etl           : " + (etlOk ? etlPath : "(missing)"));
        builder.AppendLine("wprOutput     : " + (string.IsNullOrWhiteSpace(wprOutput) ? _wprOutput : wprOutput));

        try
        {
            var driver = Path.Combine(Path.GetDirectoryName(PackageLog.Directory ?? "") ?? "", "driver", "DrvEncVault.sys");
            if (File.Exists(driver))
            {
                var version = FileVersionInfo.GetVersionInfo(driver);
                builder.AppendLine("driver        : " + (version.FileVersion ?? "(no version)"));
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }

        try
        {
            File.WriteAllText(Path.Combine(_sessionDirectory, "system-info.txt"), builder.ToString(), new UTF8Encoding(false));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void WriteSessionFile(string state, string etlPath)
    {
        try
        {
            var record = new
            {
                testId = _sessionId,
                state,
                startedUtc = _startedUtc.ToString("O"),
                finishedUtc = state == "stopped" ? DateTimeOffset.UtcNow.ToString("O") : "",
                sessionDirectory = _sessionDirectory,
                etl = etlPath,
                wprProfile = _wprProfile,
                computer = Environment.MachineName,
                user = Environment.UserName,
                packageVersion = ProductInfo.Version,
            };

            File.WriteAllText(
                Path.Combine(_sessionDirectory, "session.json"),
                JsonSerializer.Serialize(record, EncJson.Pretty),
                new UTF8Encoding(false));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }
}
