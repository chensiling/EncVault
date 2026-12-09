using System.IO;
using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Screenshot;
using EncClicent.Services;
using EncClicent.ViewModels;

namespace EncClicent;

/// <summary>
/// 应用入口。启动参数（--demo / --screenshot / --agent-pipe）在
/// <see cref="AppOptions"/> 里解析；正常流程是 登录窗口 → 主窗口。
/// 截图模式不显示任何窗口，渲染完八张页面后以 0 退出（验收脚本依赖它）。
/// </summary>
public partial class App : Application
{
    private AppState? _state;
    private AppOptions? _options;
    private Process? _localAgentProcess;
    private string? _localAgentStartError;
    private bool _loginCompleted;
    private bool _returnToLogin;
    private bool _screenshotMode;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;

        var options = AppOptions.Parse(e.Args);

        if (options.IsScreenshotMode)
        {
            _screenshotMode = true;
            Dispatcher.InvokeAsync(async () =>
            {
                var exitCode = await ScreenshotRunner.RunAsync(options);
                Shutdown(exitCode);
            });
            return;
        }

        if (options.LifecycleSelfTest)
        {
            // 无窗口自检：用记录型 Agent 替身断言“登录激活 / 注销退出停用 / 幂等 /
            // 演示模式不碰真实 Agent / 失败保留真实原因 / 停用超时不阻塞退出”。
            _screenshotMode = true;   // 无头模式：异常直接退出，不弹 MessageBox。
            Dispatcher.InvokeAsync(async () =>
            {
                var exitCode = await Diagnostics.ProtectionLifecycleSelfTest.RunAsync();
                Shutdown(exitCode);
            });
            return;
        }

        IAgentClient client = options.Demo ? new DemoAgentClient() : new PipeAgentClient(options.AgentPipeName);
        _options = options;
        _state = new AppState(options, client, options.Demo);

        if (options.Demo || options.SkipStartupProtection)
        {
            // 演示模式/自动化验收不碰驱动；正常启动必须先成功解锁盒子（见 EnsureStartupProtectionAsync）。
            ShowLogin();
            return;
        }

        Dispatcher.InvokeAsync(async () =>
        {
            // 启动检查失败不再直接退出：登录页会显示真实原因并禁用登录按钮，
            // 用户修复后可点“重试加载”。这是产品要求（登录按钮不可用，而不是闪退）。
            await EnsureStartupProtectionAsync();
            ShowLogin();
        });
    }

    /// <summary>
    /// 正常启动的硬性前置条件：Agent 必须在线，并且驱动已安装/加载、EncService 已启动
    /// （盒子解锁）。任何一步失败都弹窗说明原因并退出——不允许"驱动没加载也进主界面"。
    /// 这是产品要求：打开客户端就等于盒子进入可用状态；失败要明确报错，不能静默降级。
    /// </summary>
    private async Task<bool> EnsureStartupProtectionAsync()
    {
        if (_state is null)
        {
            Shutdown(1);
            return false;
        }

        Exception? probeError = null;

        // Agent 服务可能刚启动/正在做首次初始化，给约 4 秒重试窗口；仍连不上就明确报错。
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            try
            {
                using var probeTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(1.5));
                await _state.Client.PingAsync(probeTimeout.Token).ConfigureAwait(true);
                probeError = null;
                break;
            }
            catch (Exception exception) when (exception is IOException or TimeoutException
                                                  or OperationCanceledException
                                                  or EncClicent.Contracts.Ipc.AgentException
                                                  or ObjectDisposedException)
            {
                probeError = exception;
                if (attempt < 3)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(700)).ConfigureAwait(true);
                }
            }
        }

        if (probeError is not null)
        {
            // 没有现成的 Agent（服务装没装都无所谓）：UI 自己拉起包内 Agent，走 UAC 一次，
            // 由它以管理员身份安装/加载驱动、启动密钥服务。这样用户不用先 --install 服务，
            // 也不用跑任何脚本。
            _localAgentProcess = TryStartBundledAgent();
            if (_localAgentProcess is not null)
            {
                for (var attempt = 1; attempt <= 15; attempt++)
                {
                    try
                    {
                        using var probeTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                        await _state.Client.PingAsync(probeTimeout.Token).ConfigureAwait(true);
                        probeError = null;
                        break;
                    }
                    catch (Exception exception) when (exception is IOException or TimeoutException
                                                          or OperationCanceledException
                                                          or EncClicent.Contracts.Ipc.AgentException
                                                          or ObjectDisposedException)
                    {
                        probeError = exception;
                        await Task.Delay(TimeSpan.FromMilliseconds(700)).ConfigureAwait(true);
                    }
                }
            }
        }

        if (probeError is not null)
        {
            RecordStartupFailure(
                "无法连接 EncVault Agent，驱动和密钥服务无法启动。\n\n" +
                "客户端会尝试用包内的 agent\\EncClicent.Agent.exe 自动启动 Agent（需要 UAC 管理员权限）。\n" +
                "如果 UAC 被取消或 Agent 文件缺失，请确认包完整，或手动执行：\n" +
                "  .\\agent\\EncClicent.Agent.exe --console\n\n" +
                (_localAgentStartError is { } startError ? "启动 Agent 失败：" + startError + "\n\n" : "") +
                "底层错误：" + probeError.Message);
            return false;
        }

        // --test：必须在激活驱动之前开始 ETL，才能录到驱动加载/首次 I/O。
        // 失败就阻止登录：测试模式没有 ETL 就没有证据，不能静默降级。
        if (_options?.TestMode == true)
        {
            try
            {
                using var testTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                var test = await _state.Client.BeginTestSessionAsync(
                    new TestSessionRequest { OperatorName = Environment.UserName },
                    testTimeout.Token).ConfigureAwait(true);

                if (!test.Active)
                {
                    RecordStartupFailure(
                        "测试模式 ETL 启动失败，已阻止登录（--test 必须录制驱动 ETL）。\n\n" +
                        test.Message +
                        "\n\n请确认：包内 tools\\DrvEncVault.wprp 存在；没有其他 WPR 会话；Agent 以管理员/SYSTEM 运行。");
                    return false;
                }

                Infrastructure.ClientLog.WriteProtection(
                    "测试模式 ETL 已开始：" + test.SessionDirectory);
            }
            catch (Exception exception) when (exception is IOException or TimeoutException
                                                  or OperationCanceledException
                                                  or EncClicent.Contracts.Ipc.AgentException
                                                  or ObjectDisposedException)
            {
                RecordStartupFailure("测试模式 ETL 启动失败，已阻止登录。\n\n" + exception.Message);
                return false;
            }
        }

        var reply = await _state.Protection.ActivateAsync().ConfigureAwait(true);
        var failure = _state.Protection.LastFailure;

        if (reply is null || !reply.Success || !reply.Armed || failure is not null)
        {
            RecordStartupFailure(
                "盒子保护启动失败：驱动/密钥服务未就绪。\n\n" +
                (failure ?? reply?.Message ?? "Agent 未返回可读原因（详见 %ProgramData%\\EncVault\\client\\agent.log）。") +
                "\n\n常见原因：驱动/EncService 文件不在包内、未做测试签名（testsigning off）、" +
                "当前 Agent 不是管理员/SYSTEM、或驱动加载被安全软件拦截。");
            return false;
        }

        Infrastructure.ClientLog.WriteProtection(
            "启动检查通过：盒子已解锁（" + reply.Message + "）。");
        return true;
    }

    /// <summary>
    /// 找包内 Agent 并请求 UAC 启动。返回 null 表示没找到可执行文件或 UAC 被取消；
    /// 具体原因写入 <see cref="_localAgentStartError"/>，登录页会显示并禁用登录按钮。
    /// </summary>
    private Process? TryStartBundledAgent()
    {
        _localAgentStartError = null;
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "EncClicent.Agent.exe"),
            Path.Combine(AppContext.BaseDirectory, "..", "agent", "EncClicent.Agent.exe"),
            Path.Combine(AppContext.BaseDirectory, "..", "..", "agent", "EncClicent.Agent.exe"),
        };

        string? agentExe = null;
        foreach (var candidate in candidates)
        {
            var full = Path.GetFullPath(candidate);
            if (File.Exists(full))
            {
                agentExe = full;
                break;
            }
        }

        if (agentExe is null)
        {
            _localAgentStartError = "包内找不到 EncClicent.Agent.exe（应在 ui 同级的 agent\\ 目录）。";
            return null;
        }

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = agentExe,
                Arguments = "--console --parent-pid " + Environment.ProcessId +
                            " --pipe-name " + (_state?.PipeName ?? "EncVaultAgent-v1"),
                WorkingDirectory = Path.GetDirectoryName(agentExe) ?? AppContext.BaseDirectory,
                UseShellExecute = true,     // UAC 需要 ShellExecute + runas
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
            };

            Infrastructure.ClientLog.WriteProtection("未发现运行中的 Agent，请求 UAC 启动包内 Agent：" + agentExe);
            return Process.Start(startInfo);
        }
        catch (Exception exception)
        {
            _localAgentStartError = exception.Message;
            Infrastructure.ClientLog.WriteProtection("启动包内 Agent 失败：" + exception.Message);
            return null;
        }
    }

    /// <summary>记录启动失败原因（登录页展示并禁用登录按钮），不弹窗、不退出。</summary>
    private void RecordStartupFailure(string message)
    {
        var logHint = Infrastructure.ClientLog.PackageLogDirectory is { } packageLogDirectory
            ? "\n\n诊断日志目录（可直接打包发回）：" + packageLogDirectory
            : "\n\n诊断日志：" + Infrastructure.ClientLog.LogFilePath;

        if (_state is not null)
        {
            _state.StartupProtectionError = message + logHint;
        }

        try
        {
            Infrastructure.ClientLog.WriteProtection("启动失败：" + message.Replace("\r", " ").Replace("\n", " "));
        }
        catch
        {
            // 启动失败路径的日志本身不能影响登录页展示。
        }
    }
    private void ShowLogin()
    {
        if (_state is null)
        {
            Shutdown(1);
            return;
        }

        var viewModel = new LoginViewModel(_state);
        viewModel.RetryProtectionRequested += async (_, _) =>
        {
            await EnsureStartupProtectionAsync();
            viewModel.RefreshProtectionState();
        };
        LoginWindow? window = null;

        viewModel.LoginSucceeded += (_, session) =>
        {
            _loginCompleted = true;
            _state.Session = session;
            viewModel.Dispose();
            window?.Close();
            ShowMain();
        };

        window = new LoginWindow(viewModel);
        window.Closed += (_, _) =>
        {
            if (!_loginCompleted)
            {
                Shutdown(0);
            }

            _loginCompleted = false;
        };

        MainWindow = window;
        window.Show();
    }

    private void ShowMain()
    {
        if (_state?.Session is null)
        {
            ShowLogin();
            return;
        }

        var viewModel = new MainViewModel(_state);
        var window = new MainWindow(viewModel, _state);

        viewModel.LogoutRequested += (_, _) =>
        {
            _returnToLogin = true;
            viewModel.Stop();
            window.Close();
        };

        window.Closed += (_, _) =>
        {
            viewModel.Dispose();

            if (_returnToLogin)
            {
                _returnToLogin = false;
                ShowLogin();
            }
            else
            {
                Shutdown(0);
            }
        };

        MainWindow = window;
        window.Show();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        WriteCrashLog(e.Exception, "DispatcherUnhandledException");
        e.Handled = true;

        if (_screenshotMode)
        {
            Shutdown(3);
            return;
        }

        MessageBox.Show(
            "客户端遇到未处理的异常，已记录日志并继续运行。\n\n" + e.Exception.Message,
            "EncVault 客户端",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        WriteCrashLog(e.Exception, "UnobservedTaskException");
        e.SetObserved();
    }

    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception exception)
        {
            WriteCrashLog(exception, "AppDomainUnhandledException");
        }
    }

    private static void WriteCrashLog(Exception exception, string source)
    {
        try
        {
            var directory = Path.Combine(Path.GetTempPath(), "EncVault.Client");
            Directory.CreateDirectory(directory);
            var path = Path.Combine(directory, $"crash-{DateTime.Now:yyyyMMdd-HHmmss}.log");
            File.WriteAllText(
                path,
                $"[{DateTimeOffset.Now:O}] {source}\n{exception}\n");
        }
        catch
        {
            // 崩溃日志本身就是兜底，写不出来也不能再抛。
        }
    }

    /// <summary>
    /// 退出兜底：无论从哪条路径关闭进程，都在这里再确认一次“盒子已锁定”。
    /// 生命周期协调器是幂等的（每个会话最多停用一次），所以主窗口关闭/注销已经
    /// 停用过的情况下这里只会写一行“跳过重复停用”的日志，不会重复调用 Agent。
    /// 最多等待 2~3 秒，失败只写日志，绝不阻塞退出。
    /// </summary>
    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            if (_state is not null && _state.Protection.IsRealAgent)
            {
                var ok = _state.Protection.DeactivateBlocking(
                    ProtectionLifecycle.DeactivationTimeout,
                    out var message);

                if (!ok)
                {
                    Infrastructure.ClientLog.WriteProtection("App.OnExit：盒子锁定未确认：" + message);
                }

                // 测试模式：盒子锁定之后再停 ETL，这样 .etl 能覆盖到 EncService 停止。
                if (_options?.TestMode == true)
                {
                    var etlOk = _state.Protection.EndTestSessionBlocking(
                        TimeSpan.FromSeconds(40),
                        out var etlMessage);

                    Infrastructure.ClientLog.WriteProtection(
                        "App.OnExit：测试 ETL 收尾 " + (etlOk ? "完成" : "未确认") + "：" + etlMessage);
                }
            }
        }
        catch
        {
            // 退出路径的兜底不允许抛出：任何异常都不能阻止进程退出。
        }

        // 临时拉起的 Agent 不能由 UI 硬杀：它自带父进程看门狗，UI 退出/崩溃后
        // 会优雅停 EncService 锁盒再退出。这里只释放进程句柄，避免误杀留下孤儿密钥服务。
        _localAgentProcess?.Dispose();
        _localAgentProcess = null;

        base.OnExit(e);
    }
}
