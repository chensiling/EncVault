using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Services;
using EncClicent.ViewModels;

namespace EncClicent.Screenshot;

/// <summary>
/// 截图自检模式（--screenshot &lt;dir&gt;）：用演示数据构造登录窗口与主窗口，
/// 但不 Show 任何窗口，直接对窗口内容做 Measure/Arrange 后用 RenderTargetBitmap
/// 渲染 1440x900 PNG。
///
/// 2026-11-15 需求：UI 只保留登录 / 脱密申请 / 白名单申请 / 服务器状态 / 盒子文件页。
/// 00-login.png、01-decrypt.png、02-whitelist.png、03-server.png、04-box-files.png。
///
/// 之所以用“渲染内容”而不是截屏：无窗口、无需桌面会话，验收脚本在任何
/// 交互式/非交互式环境下都能跑；同时能保证每张图严格 1440x900。
/// </summary>
public static class ScreenshotRunner
{
    private const int Width = 1440;
    private const int Height = 900;

    /// <summary>执行截图；返回进程退出码（0 = 全部成功）。</summary>
    public static async Task<int> RunAsync(AppOptions options)
    {
        var outputDirectory = Path.GetFullPath(options.ScreenshotDirectory!);
        var log = new StringBuilder();
        ConsoleBridge.AttachParentConsole();

        void Note(string message)
        {
            log.AppendLine(message);
            try
            {
                Console.WriteLine(message);
            }
            catch
            {
                // 无控制台时只写日志文件。
            }
        }

        try
        {
            Directory.CreateDirectory(outputDirectory);
            Note($"EncVault 客户端截图模式 · 输出目录 {outputDirectory}");

            // 1) 建立一个已登录的运行状态。普通 --screenshot 用演示数据；
            // --live-screenshot 连接真实 Agent，供 VM 里读取真实盒状态。
            IAgentClient client;
            LoginSession session;

            if (options.LiveScreenshot)
            {
                var liveClient = new PipeAgentClient(options.AgentPipeName);
                _ = await liveClient.PingAsync(CancellationToken.None);
                session = await liveClient.LoginAsync(
                    new LoginRequest
                    {
                        UserName = Environment.UserName,
                        TenantId = "acme",
                        Role = UserRole.User,
                    },
                    CancellationToken.None);
                client = liveClient;
                Note($"LIVE: 已连接 Agent 管道 {liveClient.DisplayName}，用户 {session.UserName}");
            }
            else
            {
                client = new DemoAgentClient();
                session = await client.LoginAsync(
                    new LoginRequest
                    {
                        UserName = "张伟",
                        TenantId = "acme",
                        Role = UserRole.User,
                    },
                    CancellationToken.None);
            }

            var state = new AppState(options, client, isDemo: !options.LiveScreenshot)
            {
                Session = session,
                AgentReachable = options.LiveScreenshot,
                AgentError = options.LiveScreenshot ? "" : "截图模式使用内置演示数据",
            };

            // 2) 登录页（不 Show，只渲染内容）。
            var loginViewModel = new LoginViewModel(state);
            await loginViewModel.StartAsync();
            var loginWindow = new LoginWindow(loginViewModel);
            await PumpLayoutAsync();
            SavePng(loginWindow.RootContent, Path.Combine(outputDirectory, "00-login.png"));
            Note("已生成 00-login.png（登录 / 品牌区 + Agent 状态 + 解锁说明）");
            CloseQuietly(loginWindow);

            // 3) 主窗口：脱密申请、进程白名单申请两页。
            var mainViewModel = new MainViewModel(state);
            await mainViewModel.InitializeAsync();
            await mainViewModel.Whitelist.LoadRequestsAsync();
            var mainWindow = new MainWindow(mainViewModel, state);
            var mainRoot = mainWindow.RootContent;

            if (options.LiveScreenshot)
            {
                var snapshot = await client.GetSnapshotAsync(CancellationToken.None);
                var sweep = snapshot.BoxSweep;
                Note($"BOX_STATE: {sweep?.State}");
                Note($"BOX_MESSAGE: {sweep?.Message}");
                Note($"BOX_SCANNED: {sweep?.ScannedFiles}/{sweep?.TotalFiles}");
            }

            var shots = new (int TabIndex, string FileName, string Caption)[]
            {
                (0, "01-decrypt.png", "脱密申请 / 源文件 + 箱外目标 + 一次性 token 流程"),
                (1, "02-whitelist.png", "进程白名单申请 / 当前白名单 + 提交申请（服务端审批后签名下发）"),
                (3, "03-server.png", "服务器状态 / 真实服务端连接配置 + 设备/文件/权限只读视图"),
                (2, "04-box-files.png", "盒子文件 / 服务端下发文件 + 读/写/删/改名权限"),
            };

            foreach (var shot in shots)
            {
                mainViewModel.SelectedTabIndex = shot.TabIndex;

                if (shot.TabIndex == 1 && string.IsNullOrWhiteSpace(mainViewModel.Whitelist.ImagePath))
                {
                    // 截图时预填一个真实路径，让“提交申请”按钮处于可用态（不实际提交）。
                    mainViewModel.Whitelist.ImagePath = @"C:\Windows\System32\notepad.exe";
                }


                if (shot.TabIndex == 0)
                {
                    // 截图时预填示例路径，让“申请脱密”按钮处于可用态（不实际发起）。
                    if (string.IsNullOrWhiteSpace(mainViewModel.Decrypt.SourcePath))
                    {
                        mainViewModel.Decrypt.SourcePath = @"C:\testbox\hello.enc";
                    }

                    if (string.IsNullOrWhiteSpace(mainViewModel.Decrypt.DestinationPath))
                    {
                        mainViewModel.Decrypt.DestinationPath = @"C:\testbox-out\hello.txt";
                    }
                }

                try
                {
                    await PumpLayoutAsync(140);

                    var path = Path.Combine(outputDirectory, shot.FileName);
                    SavePng(mainRoot, path);
                    Note($"已生成 {shot.FileName}（{shot.Caption}）");
                }
                catch (Exception exception)
                {
                    Note($"截图 {shot.FileName} 失败：{exception}");
                    throw;
                }
            }

            CloseQuietly(mainWindow);
            WriteLog(outputDirectory, log, success: true);
            Note($"截图完成：{shots.Length + 1} 张 PNG，全部 1440x900。");
            return 0;
        }
        catch (Exception exception)
        {
            Note("截图失败：" + exception);
            WriteLog(outputDirectory, log, success: false);
            return 2;
        }
    }

    /// <summary>关闭一个从未 Show 过的窗口；无论是否成功都不影响截图结论。</summary>
    private static void CloseQuietly(Window window)
    {
        try
        {
            window.Close();
        }
        catch
        {
            // 未显示的窗口在个别 .NET 版本上关闭会抛异常，这里忽略。
        }
    }

    /// <summary>把元素按 1440x900 布局并渲染成 PNG。</summary>
    private static void SavePng(FrameworkElement root, string path)
    {
        root.Width = Width;
        root.Height = Height;
        root.Measure(new Size(Width, Height));
        root.Arrange(new Rect(0, 0, Width, Height));
        root.UpdateLayout();

        // 第二遍布局：让第一次 Arrange 期间创建的模板（TabItem 内容、ItemsPresenter）
        // 也完成测量，避免截图里出现未布局的空行。
        root.Measure(new Size(Width, Height));
        root.Arrange(new Rect(0, 0, Width, Height));
        root.UpdateLayout();

        var bitmap = new RenderTargetBitmap(Width, Height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(root);

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));

        using var stream = File.Create(path);
        encoder.Save(stream);
    }

    /// <summary>让 Dispatcher 处理一轮布局/绑定，再等待一小段时间让模板稳定。</summary>
    private static async Task PumpLayoutAsync(int delayMilliseconds = 90)
    {
        await Dispatcher.Yield(DispatcherPriority.Loaded);
        await Task.Delay(delayMilliseconds);
        await Dispatcher.Yield(DispatcherPriority.Background);
    }

    private static void WriteLog(string directory, StringBuilder log, bool success)
    {
        try
        {
            log.AppendLine(success ? "RESULT: OK" : "RESULT: FAILED");
            File.WriteAllText(
                Path.Combine(directory, "screenshot.log"),
                log.ToString(),
                new UTF8Encoding(false));
        }
        catch
        {
            // 日志写不出来不影响退出码判断（验收以 PNG 与退出码为准）。
        }
    }
}
