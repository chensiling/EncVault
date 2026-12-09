using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using EncClicent.Contracts;
using EncClicent.Agent;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent.Protection;

/// <summary>启动密钥服务的结果。"Reused" = 复用了一个已在运行的 EncService，没有新起进程。</summary>
internal sealed class KeyServiceStartResult
{
    public bool Success { get; init; }

    public bool Reused { get; init; }

    public int ProcessId { get; init; }

    public string Message { get; init; } = "";
}

/// <summary>停止密钥服务的结果。盒子锁定与否取决于这里是否真的没有 EncService 进程了。</summary>
internal sealed class KeyServiceStopResult
{
    public bool Success { get; init; }

    /// <summary>调用前是否真有进程在跑（false = 本来就锁着，幂等成功）。</summary>
    public bool WasRunning { get; init; }

    /// <summary>被停止的进程 PID（外部启动的也会停，见类注释）。</summary>
    public IReadOnlyList<int> ProcessIds { get; init; } = Array.Empty<int>();

    public string Message { get; init; } = "";
}

/// <summary>
/// EncService.exe（密钥服务）的启停。它是盒子是否解锁的开关：
///
///   * 运行中 = 驱动可以拿到 DEK → 受信进程能读明文（盒子解锁）；
///   * 停止   = 驱动对加密文件的每次读写都 fail closed 拒绝（盒子锁定）。
///
/// 为什么停用时不卸载驱动：锁盒期间驱动仍在拦截"盒内明文写入"——只要过滤器
/// 还在，新写入的文件仍会被加密/拒绝；卸载驱动则会让盒子里的目录变成普通目录，
/// 明文可以落盘。这是本项目的安全边界（见 CLAUDE.md 驱动/多像章节）。
///
/// 为什么停用连外部启动的 EncService 也杀：Deactivate 的语义是"现在锁盒"，
/// 留一个不是本 Agent 启动的密钥服务在跑，盒子其实没锁上，等于伪造成功。
/// 调用方（ProtectionManager）必须在 Message 里如实说明"停掉了外部进程"。
///
/// 进程用 Process.Start（UseShellExecute=false, CreateNoWindow=true）直接拉起，
/// 不注册为 Windows 服务：与 dev-filter.ps1 service-start 的 phase-4 形态一致，
/// 且密钥服务没有 SCM 依赖；这样 VM 包不需要额外安装步骤。
/// </summary>
internal sealed class KeyServiceHost
{
    /// <summary>启动后等待多久确认存活。EncService 在密钥库/参数错误时会立即退出，1.5 秒足够分辨。</summary>
    private static readonly TimeSpan StartupProbeWindow = TimeSpan.FromMilliseconds(1500);

    /// <summary>每次确认存活轮询的间隔。</summary>
    private static readonly TimeSpan StartupProbeInterval = TimeSpan.FromMilliseconds(50);

    private readonly AgentConfig _config;
    private readonly AgentLog _log;
    private readonly string _dataDirectory;
    private readonly string _policyFilePath;

    private Process? _ownedProcess;
    private readonly ServerClient _serverClient = new();

    public KeyServiceHost(AgentConfig config, AgentLog log, string dataDirectory, string policyFilePath)
    {
        _config = config;
        _log = log;
        _dataDirectory = dataDirectory;
        _policyFilePath = policyFilePath;
    }

    /// <summary>设备密钥不存在时生成一次（已存在绝不重生成，否则会破坏现有信封）。</summary>
    private bool TryEnsureDeviceKey(string exePath, out string message)
    {
        message = "";
        var deviceDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EncVault",
            "device");
        var privateKey = Path.Combine(deviceDirectory, "device-key.dpapi");

        if (File.Exists(privateKey))
        {
            return true;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? _dataDirectory,
        };

        startInfo.ArgumentList.Add("--init-device-key");
        startInfo.ArgumentList.Add("--device-key-dir");
        startInfo.ArgumentList.Add(deviceDirectory);

        try
        {
            using var process = Process.Start(startInfo);

            if (process is null)
            {
                message = "Process.Start 返回空";
                return false;
            }

            if (!process.WaitForExit(15000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                message = "设备密钥生成超时（15 秒）";
                return false;
            }

            var output = process.StandardOutput.ReadToEnd() +
                         process.StandardError.ReadToEnd();

            if (process.ExitCode == 0 && File.Exists(privateKey))
            {
                message = "已生成设备密钥";
                return true;
            }

            message = $"退出码 {process.ExitCode}：{output.Trim()}";
            return false;
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or IOException)
        {
            message = exception.GetType().Name + "：" + exception.Message;
            return false;
        }
    }

    /// <summary>
    /// 以一次性命令注册本设备（幂等：服务端按 fingerprint 复用已有记录）。
    /// 必须在密钥服务启动前执行，否则 delivery 没有设备信封可解。
    /// </summary>
    private bool TryEnrollDevice(string exePath, string serverUrl, out string message)
    {
        message = "";

        var startInfo = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? _dataDirectory,
        };

        startInfo.ArgumentList.Add("--server");
        startInfo.ArgumentList.Add(serverUrl);

        if (!string.IsNullOrWhiteSpace(_config.ServerCertPin))
        {
            startInfo.ArgumentList.Add("--server-cert-pin");
            startInfo.ArgumentList.Add(_config.ServerCertPin.Trim());
        }

        startInfo.ArgumentList.Add("--enroll-device");
        startInfo.ArgumentList.Add(_config.ServerEnrollCode.Trim());

        try
        {
            using var process = Process.Start(startInfo);

            if (process is null)
            {
                message = "Process.Start 返回空";
                return false;
            }

            if (!process.WaitForExit(20000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                message = "注册命令超时（20 秒）";
                return false;
            }

            var output = process.StandardOutput.ReadToEnd() +
                         process.StandardError.ReadToEnd();

            if (process.ExitCode == 0 && output.Contains("STATE: ENROLLED", StringComparison.Ordinal))
            {
                message = "已注册";
                return true;
            }

            message = $"退出码 {process.ExitCode}：{output.Trim()}";
            return false;
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or IOException)
        {
            message = exception.GetType().Name + "：" + exception.Message;
            return false;
        }
    }

    /// <summary>当前是否有 EncService 进程在运行（含外部启动的）。</summary>
    public static bool TryGetRunningProcessId(out int processId)
    {
        processId = 0;

        try
        {
            var processes = Process.GetProcessesByName(ProductInfo.KeyServiceProcessName);

            try
            {
                if (processes.Length > 0)
                {
                    processId = processes[0].Id;
                }

                return processes.Length > 0;
            }
            finally
            {
                foreach (var process in processes)
                {
                    process.Dispose();
                }
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or Win32Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// 确保 EncService 在运行：已在运行则复用（不重复拉进程），否则启动并等 1.5 秒
    /// 确认没有立刻退出。启动参数与 dev-filter.ps1 service-start 对齐：
    /// <c>--log &lt;数据目录&gt;\encservice.log [--dev-key]</c>，并在策略文件不是
    /// EncService 默认位置时补 <c>--policy-file</c>（--data-dir 隔离运行时必须，
    /// 否则服务会去读 %ProgramData% 里的旧策略）。
    /// </summary>
    public KeyServiceStartResult EnsureRunning(string exePath)
    {
        if (TryGetRunningProcessId(out var existingPid))
        {
            return new KeyServiceStartResult
            {
                Success = true,
                Reused = true,
                ProcessId = existingPid,
                Message = $"EncService 已在运行（PID {existingPid}），本次复用、未重启；其 KEK 模式与策略文件路径沿用原进程，需与当前加密语料/策略一致。",
            };
        }

        if (!File.Exists(exePath))
        {
            return new KeyServiceStartResult
            {
                Success = false,
                Message = $"找不到密钥服务可执行文件：{exePath}。",
            };
        }

        var logPath = PackageLog.Directory is { } packageLogDirectory
            ? Path.Combine(packageLogDirectory, "encservice.log")
            : Path.Combine(_dataDirectory, "encservice.log");
        var startInfo = new ProcessStartInfo
        {
            FileName = exePath,
            // 不弹控制台窗口；EncService 自己的 --log 是唯一可靠的诊断通道
            // （CLAUDE.md：转发 stdout 的方案在 VM 里什么也看不到）。
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? _dataDirectory,
        };

        startInfo.ArgumentList.Add("--log");
        startInfo.ArgumentList.Add(logPath);

        if (_config.KeyServiceUseDevKey)
        {
            startInfo.ArgumentList.Add("--dev-key");
        }

        var serverUrl = (_config.ServerUrl ?? "").Trim();
        var serverMode = !string.IsNullOrWhiteSpace(serverUrl);

        if (serverMode)
        {
            var signingKeyPath = Path.Combine(_dataDirectory, "server-signing.pub.xml");
            var key = _serverClient.DownloadSigningKey(_config, signingKeyPath);

            if (!key.Success)
            {
                return new KeyServiceStartResult
                {
                    Success = false,
                    Message = "服务端模式无法取得签名公钥：" + key.Message,
                };
            }

            startInfo.ArgumentList.Add("--server");
            startInfo.ArgumentList.Add(serverUrl);
            startInfo.ArgumentList.Add("--server-key");
            startInfo.ArgumentList.Add(signingKeyPath);

            if (!string.IsNullOrWhiteSpace(_config.ServerCertPin))
            {
                startInfo.ArgumentList.Add("--server-cert-pin");
                startInfo.ArgumentList.Add(_config.ServerCertPin.Trim());
            }

            if (!string.IsNullOrWhiteSpace(_config.ServerEnrollCode))
            {
                if (!TryEnsureDeviceKey(exePath, out var deviceKeyError))
                {
                    return new KeyServiceStartResult
                    {
                        Success = false,
                        Message = "设备密钥初始化失败：" + deviceKeyError,
                    };
                }

                if (!TryEnrollDevice(exePath, serverUrl, out var enrollError))
                {
                    return new KeyServiceStartResult
                    {
                        Success = false,
                        Message = "设备注册失败：" + enrollError,
                    };
                }

                _log.Info("设备已注册到服务端。");
            }

            if (_config.ServerDeliveryEnabled)
            {
                var staging = Path.Combine(_dataDirectory, "staging");
                Directory.CreateDirectory(staging);
                startInfo.ArgumentList.Add("--deliver");
                startInfo.ArgumentList.Add("--staging");
                startInfo.ArgumentList.Add(staging);
                _log.Info($"文件下发已启用：staging={staging}");
            }

            _log.Info($"EncService 服务端模式：{serverUrl}（签名公钥 {signingKeyPath}）");
        }
        else if (!IsDefaultPolicyFilePath(_policyFilePath))
        {
            startInfo.ArgumentList.Add("--policy-file");
            startInfo.ArgumentList.Add(_policyFilePath);
        }

        Process? process;

        try
        {
            process = Process.Start(startInfo);
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or IOException)
        {
            return new KeyServiceStartResult
            {
                Success = false,
                Message = $"启动 EncService 失败（{exePath}）：{exception.GetType().Name}：{exception.Message}",
            };
        }

        if (process is null)
        {
            return new KeyServiceStartResult
            {
                Success = false,
                Message = $"启动 EncService 失败：Process.Start 返回空（{exePath}）。",
            };
        }

        // 等一小段时间确认存活：EncService 在密钥库加载失败、参数错误、日志文件
        // 不可写时会立即退出；只看 Process.Start 成功就报激活成功是伪造成功。
        var deadline = Environment.TickCount64 + (long)StartupProbeWindow.TotalMilliseconds;

        while (Environment.TickCount64 < deadline)
        {
            Thread.Sleep(StartupProbeInterval);

            try
            {
                if (process.HasExited)
                {
                    var exitCode = process.ExitCode;
                    var tail = ReadLogTail(logPath);
                    process.Dispose();
                    _ownedProcess = null;

                    return new KeyServiceStartResult
                    {
                        Success = false,
                        Message =
                            $"EncService 启动后立即退出（退出码 {exitCode}），盒子未解锁。" +
                            $"服务日志：{logPath}{tail}",
                    };
                }
            }
            catch (InvalidOperationException)
            {
                // 进程句柄失效（已退出且无法取退出码）：按失败处理，不留假成功。
                process.Dispose();
                _ownedProcess = null;

                return new KeyServiceStartResult
                {
                    Success = false,
                    Message = $"EncService 启动后进程句柄失效（很可能已退出），盒子未解锁。服务日志：{logPath}{ReadLogTail(logPath)}",
                };
            }
        }

        _ownedProcess = process;
        var keyMode = _config.KeyServiceUseDevKey ? "phase-3 测试 KEK（--dev-key）" : "DPAPI 保护的 KEK 文件";
        _log.Info($"已启动 EncService（PID {process.Id}，{keyMode}，日志 {logPath}）");

        return new KeyServiceStartResult
        {
            Success = true,
            Reused = false,
            ProcessId = process.Id,
            Message = $"EncService 已启动（PID {process.Id}，{keyMode}，日志 {logPath}）",
        };
    }

    /// <summary>
    /// 停止所有 EncService 进程（本 Agent 启动的与外部启动的都停），并复核确实
    /// 没有残留，否则如实返回失败——只要还有一个密钥服务在跑，盒子就没有锁定。
    /// </summary>
    public KeyServiceStopResult Stop()
    {
        Process[] processes;

        try
        {
            processes = Process.GetProcessesByName(ProductInfo.KeyServiceProcessName);
        }
        catch (Exception exception) when (exception is InvalidOperationException or Win32Exception)
        {
            return new KeyServiceStopResult
            {
                Success = false,
                Message = $"枚举 EncService 进程失败，无法确认盒子已锁定：{exception.Message}",
            };
        }

        if (processes.Length == 0)
        {
            _ownedProcess?.Dispose();
            _ownedProcess = null;

            return new KeyServiceStopResult
            {
                Success = true,
                WasRunning = false,
                Message = "EncService 未运行（盒子本已处于 fail closed 锁定状态）。",
            };
        }

        var stopped = new List<int>();
        var failures = new List<string>();

        foreach (var process in processes)
        {
            try
            {
                var pid = process.Id;
                process.Kill(entireProcessTree: false);

                if (process.WaitForExit(3000))
                {
                    stopped.Add(pid);
                    _log.Info($"已停止 EncService（PID {pid}）。");
                }
                else
                {
                    failures.Add($"PID {pid} 在 3 秒内没有退出");
                }
            }
            catch (InvalidOperationException)
            {
                // 枚举与 Kill 之间进程自己退出了：结果仍是"没有这个进程了"，不算失败。
                _log.Info("EncService 在停止前已自行退出。");
            }
            catch (Exception exception) when (exception is Win32Exception or NotSupportedException)
            {
                failures.Add($"{exception.GetType().Name}：{exception.Message}");
            }
            finally
            {
                process.Dispose();
            }
        }

        _ownedProcess?.Dispose();
        _ownedProcess = null;

        // 复核：只要还能枚举到同名进程，就不能说盒子已锁定。
        try
        {
            var remaining = Process.GetProcessesByName(ProductInfo.KeyServiceProcessName);

            try
            {
                foreach (var process in remaining)
                {
                    failures.Add($"仍有 EncService 进程在运行（PID {process.Id}）");
                }
            }
            finally
            {
                foreach (var process in remaining)
                {
                    process.Dispose();
                }
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or Win32Exception)
        {
            failures.Add($"停止后无法复核进程列表：{exception.Message}");
        }

        if (failures.Count > 0)
        {
            return new KeyServiceStopResult
            {
                Success = false,
                WasRunning = true,
                ProcessIds = stopped,
                Message =
                    $"无法完全停止 EncService，盒子可能仍处于解锁状态：" +
                    $"{string.Join("；", failures)}。驱动未做卸载。",
            };
        }

        var pids = stopped.Count > 0 ? "（PID " + string.Join(", ", stopped) + "）" : "";
        return new KeyServiceStopResult
        {
            Success = true,
            WasRunning = true,
            ProcessIds = stopped,
            Message = $"已停止 EncService{pids}；盒子进入 fail closed 锁定状态。",
        };
    }

    /// <summary>EncService 默认读的策略文件（ServicePrivate.h 的 ENC_DEFAULT_POLICY_FILE）。</summary>
    public static string DefaultPolicyFilePath()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        return string.IsNullOrWhiteSpace(programData)
            ? Path.Combine(AppContext.BaseDirectory, ProductInfo.PolicyFileName)
            : Path.Combine(programData, ProductInfo.DataRootName, ProductInfo.PolicyFileName);
    }

    private static bool IsDefaultPolicyFilePath(string policyFilePath)
    {
        try
        {
            return string.Equals(
                Path.GetFullPath(policyFilePath).TrimEnd('\\'),
                Path.GetFullPath(DefaultPolicyFilePath()).TrimEnd('\\'),
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>读取服务日志末尾几行，附到"启动后立即退出"的错误里（密钥库错误只有它写着）。</summary>
    private static string ReadLogTail(string logPath)
    {
        try
        {
            if (!File.Exists(logPath))
            {
                return "（日志文件不存在）";
            }

            // EncService 一直持有日志句柄（FILE_SHARE_READ|WRITE），读方必须允许写共享。
            using var stream = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            var text = reader.ReadToEnd();
            var lines = text
                .Split('\n')
                .Select(line => line.TrimEnd('\r'))
                .Where(line => line.Length > 0)
                .TakeLast(8)
                .ToList();

            return lines.Count == 0
                ? "（日志为空）"
                : "（日志末尾：" + string.Join(" / ", lines) + "）";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return $"（读取日志失败：{exception.Message}）";
        }
    }
}
