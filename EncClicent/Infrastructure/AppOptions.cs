namespace EncClicent.Infrastructure;

/// <summary>
/// 命令行选项（App.OnStartup 解析）。启动参数刻意保持极简：
/// <list type="bullet">
///   <item><c>--demo</c>：强制使用演示数据（不连 Agent）；</item>
///   <item><c>--screenshot &lt;dir&gt;</c>：无窗口渲染五张 1440x900 截图后退出（登录 / 脱密申请 / 白名单申请 / 服务器状态 / 盒子文件）；</item>
///   <item><c>--agent-pipe &lt;name&gt;</c>：覆盖 Agent 命名管道的名字；</item>
///   <item><c>--lifecycle-selftest</c>：无窗口跑保护生命周期自检（登录激活/退出停用幂等、演示模式跳过）。</item>
/// </list>
/// </summary>
public sealed class AppOptions
{
    private AppOptions()
    {
    }

    /// <summary>强制演示模式。</summary>
    public bool Demo { get; private init; }

    /// <summary>截图输出目录；非空表示进入截图模式。</summary>
    public string? ScreenshotDirectory { get; private init; }

    /// <summary>截图模式使用真实 Agent 快照（B15 box-status 真机证据），而不是演示数据。</summary>
    public bool LiveScreenshot { get; private init; }

    /// <summary>覆盖后的管道名；空表示用 ProductInfo.DefaultPipeName。</summary>
    public string? AgentPipeName { get; private init; }

    /// <summary>是否运行保护生命周期自检（无窗口，输出 PASS/FAIL 后退出）。</summary>
    public bool LifecycleSelfTest { get; private init; }

    /// <summary>
    /// 跳过“启动时解锁盒子”的强制检查。只给自动化验收/开发联调使用：
    /// 正常启动时 UI 必须先通过 Agent 安装/加载驱动并启动密钥服务，失败就报错退出。
    /// </summary>
    public bool SkipStartupProtection { get; private init; }

    /// <summary>
    /// 测试模式（<c>--test</c>）：启动时先让 Agent 开驱动 ETL（wpr.exe），失败则阻止登录；
    /// 关闭客户端时把 .etl 和全部日志写入包内 log\session-&lt;stamp&gt;\。
    /// </summary>
    public bool TestMode { get; private init; }

    /// <summary>是否截图模式。</summary>
    public bool IsScreenshotMode => !string.IsNullOrWhiteSpace(ScreenshotDirectory);

    /// <summary>解析命令行；无法识别的参数被忽略（GUI 程序不应为此启动失败）。</summary>
    public static AppOptions Parse(string[] args)
    {
        var demo = false;
        string? screenshot = null;
        var liveScreenshot = false;
        string? pipe = null;
        var lifecycleSelfTest = false;
        var skipStartupProtection = false;
        var testMode = false;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];

            switch (arg)
            {
                case "--demo":
                    demo = true;
                    break;
                case "--lifecycle-selftest":
                    lifecycleSelfTest = true;
                    break;
                case "--skip-startup-protection":
                    skipStartupProtection = true;
                    break;
                case "--test":
                case "--test-mode":
                    testMode = true;
                    break;
                case "--screenshot":
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        screenshot = args[++i];
                    }

                    break;
                case "--live-screenshot":
                case "--screenshot-live":
                    liveScreenshot = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        screenshot = args[++i];
                    }

                    break;
                case "--agent-pipe":
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        pipe = args[++i];
                    }

                    break;
                default:
                    if (arg.StartsWith("--screenshot=", StringComparison.OrdinalIgnoreCase))
                    {
                        screenshot = arg["--screenshot=".Length..];
                    }
                    else if (arg.StartsWith("--agent-pipe=", StringComparison.OrdinalIgnoreCase))
                    {
                        pipe = arg["--agent-pipe=".Length..];
                    }

                    break;
            }
        }

        return new AppOptions
        {
            Demo = demo,
            ScreenshotDirectory = string.IsNullOrWhiteSpace(screenshot) ? null : screenshot.Trim().Trim('"'),
            LiveScreenshot = liveScreenshot,
            AgentPipeName = string.IsNullOrWhiteSpace(pipe) ? null : pipe.Trim(),
            LifecycleSelfTest = lifecycleSelfTest,
            SkipStartupProtection = skipStartupProtection,
            TestMode = testMode,
        };
    }
}
