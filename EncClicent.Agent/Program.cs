using EncClicent.Agent.Native;
using EncClicent.Contracts;
using EncClicent.Contracts.Models;
using System.Diagnostics;

namespace EncClicent.Agent;

/// <summary>
/// 进程入口。模式判定顺序：
///   --help/--version → --install/--uninstall → --selftest → --service → --console →
///   无参数时先尝试作为 SCM 服务启动，失败（1063 非服务启动）再回落控制台。
/// 这个顺序让同一个 exe 既能被 SCM 用 <c>--service</c> 拉起，也能被开发者
/// 直接双击/命令行打开而不需要任何参数。
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        ConfigureConsoleEncoding();

        var options = CommandLine.Parse(args);

        if (options.ShowHelp)
        {
            Console.WriteLine(CommandLine.HelpText);
            return 0;
        }

        if (options.ShowVersion)
        {
            Console.WriteLine($"{ProductInfo.AgentDisplayName} {ProductInfo.Version}");
            Console.WriteLine($"  管道协议 : v{ProductInfo.PipeProtocolVersion}");
            Console.WriteLine($"  运行时   : .NET {Environment.Version}");
            Console.WriteLine($"  程序路径 : {AgentPaths.ExecutablePath}");
            return 0;
        }

        if (options.ParseError is not null)
        {
            Console.Error.WriteLine("参数错误：" + options.ParseError);
            Console.Error.WriteLine("使用 --help 查看完整用法。");
            return 2;
        }

        if (options.Install)
        {
            return ServiceInstaller.Install(AgentPaths.ExecutablePath);
        }

        if (options.Uninstall)
        {
            return ServiceInstaller.Uninstall();
        }

        try
        {
            if (options.ExecAction is not null)
            {
                return await ExecRunner.RunAsync(options).ConfigureAwait(false);
            }

            if (options.SelfTest)
            {
                return await SelfTestRunner.RunAsync(options).ConfigureAwait(false);
            }

            if (options.ServiceMode)
            {
                return RunService(options, allowConsoleFallback: false);
            }

            if (options.ConsoleMode)
            {
                return await RunConsoleAsync(options).ConfigureAwait(false);
            }

            // 无参数：由 SCM 拉起时 Dispatch 会阻塞到服务停止；不是服务时立刻返回标记。
            var serviceResult = RunService(options, allowConsoleFallback: true);

            if (serviceResult != WindowsServiceHost.NotStartedByScm)
            {
                return serviceResult;
            }

            Console.WriteLine("当前进程不是由 SCM 启动的，回落控制台模式（要安装服务请用 --install）。");
            return await RunConsoleAsync(options).ConfigureAwait(false);
        }
        catch (AgentException exception)
        {
            Console.Error.WriteLine("错误：" + exception.Message);
            return 1;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("未处理的异常：" + exception.Message);
            Console.Error.WriteLine(exception);
            return 1;
        }
    }

    /// <summary>
    /// 控制台/重定向输出统一用 UTF-8。中文 Windows 的默认控制台代码页是 936，
    /// 输出被重定向到文件后再按 UTF-8 读会整段乱码（验收脚本收集日志时踩过）；
    /// 服务模式没有控制台，设置会失败，忽略即可。
    /// </summary>
    private static void ConfigureConsoleEncoding()
    {
        try
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
        }
        catch (Exception exception) when (exception is IOException or PlatformNotSupportedException or ArgumentException)
        {
            // 没有控制台（服务模式）或宿主不支持时保持默认。
        }
    }

    /// <summary>
    /// Windows 服务模式。StartServiceCtrlDispatcherW 必须由主线程调用（SCM 的超时
    /// 是 30 秒），所以这里同步阻塞，不做 Task.Run。
    /// </summary>
    private static int RunService(AgentOptions options, bool allowConsoleFallback)
    {
        var paths = AgentPaths.Resolve(options);
        using var log = new AgentLog(paths.LogPath, echoToConsole: false);
        options.AgentMode = "service";

        var host = new WindowsServiceHost(
            ProductInfo.AgentServiceName,
            () => AgentRuntime.Create(paths, options, log),
            log);

        return host.Dispatch(strict: !allowConsoleFallback);
    }

    /// <summary>控制台模式：启动 Agent、打印横幅、等 Ctrl+C，然后优雅停止。</summary>
    private static async Task<int> RunConsoleAsync(AgentOptions options)
    {
        var paths = AgentPaths.Resolve(options);
        using var log = new AgentLog(paths.LogPath, echoToConsole: true);
        options.AgentMode = "console";

        AgentRuntime? runtime = null;
        using var stop = new CancellationTokenSource();

        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            // 取消默认的“立即终止”，让审计/状态文件能写完。
            eventArgs.Cancel = true;
            Console.WriteLine();
            log.Info("收到 Ctrl+C，正在优雅停止 ...");
            stop.Cancel();
        };

        Console.CancelKeyPress += cancelHandler;

        try
        {
            runtime = AgentRuntime.Create(paths, options, log);
            PrintBanner(runtime);
            await runtime.StartAsync(CancellationToken.None).ConfigureAwait(false);

            try
            {
                // 父进程（UI）退出/崩溃时自动结束：先停 EncService 锁盒，再写审计退出。
                // 这是 UI 自拉起临时 Agent 时的兜底，避免遗留"UI 已关但盒子仍解锁"。
                while (!stop.IsCancellationRequested)
                {
                    if (options.ParentProcessId > 0 && !IsProcessAlive(options.ParentProcessId))
                    {
                        log.Info($"父进程 {options.ParentProcessId} 已退出，自动停止保护（锁盒）并退出。");
                        break;
                    }

                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(1), stop.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }

            await runtime.StopAsync().ConfigureAwait(false);
            await runtime.DisposeAsync().ConfigureAwait(false);
            runtime = null;

            log.Info("Agent 已退出。");
            return 0;
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;

            if (runtime is not null)
            {
                try
                {
                    await runtime.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    log.Error("退出时清理 Agent 失败", exception);
                }
            }
        }
    }

    /// <summary>父进程是否还活着（进程不存在/已退出都返回 false）。</summary>
    private static bool IsProcessAlive(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return !process.HasExited;
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>启动横幅：数据目录 / 管道名 / 策略文件 / 服务端模式（Doc 12.11.2 的可运维性要求）。</summary>
    private static void PrintBanner(AgentRuntime runtime)
    {
        var mode = runtime.AgentMode switch
        {
            "service" => "Windows 服务",
            "selftest" => "进程内自测",
            _ => "控制台（--console）",
        };

        var server = runtime.Config.ServerMode switch
        {
            ServerMode.Mock => $"本地模拟服务 dev-mock（设备 {runtime.Config.DeviceId}）",
            ServerMode.Remote => $"远程服务端 {runtime.Config.ServerUrl}（尚未接入：相关操作会返回明确错误）",
            _ => "离线（未配置服务端）",
        };

        var banner = new[]
        {
            new string('=', 72),
            $"  {ProductInfo.AgentDisplayName} {ProductInfo.Version}（管道协议 v{ProductInfo.PipeProtocolVersion}）",
            new string('=', 72),
            $"数据目录 : {runtime.Paths.DataDirectory}",
            $"管道名   : {runtime.EffectivePipeName}",
            $"策略文件 : {runtime.PolicyFilePath}",
            $"运行模式 : {mode}",
            $"服务端   : {server}",
            $"开发模式 : {(runtime.Config.DevMode ? "是（本地模拟决策，非管理员令牌可演示审批）" : "否（权限按 Windows 令牌 + 角色校验）")}",
            new string('-', 72),
        };

        foreach (var line in banner)
        {
            Console.WriteLine(line);
        }

        runtime.Log.Info(
            $"启动横幅：数据目录={runtime.Paths.DataDirectory}；管道={runtime.EffectivePipeName}；" +
            $"策略文件={runtime.PolicyFilePath}；运行模式={mode}；服务端={server}；开发模式={runtime.Config.DevMode}");
        Console.WriteLine("按 Ctrl+C 退出。");
    }
}
