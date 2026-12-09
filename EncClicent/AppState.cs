using EncClicent.Contracts.Models;
using EncClicent.Services;

namespace EncClicent;

/// <summary>
/// 进程级运行状态：Agent 客户端、当前会话、是否为演示模式。
/// 登录窗口和主窗口共享同一个实例（App 创建并持有）；页面 ViewModel
/// 只通过它取得 <see cref="IAgentClient"/>，不自行创建连接。
/// </summary>
public sealed class AppState
{
    private readonly IAgentClient? _pipeClient;
    private IAgentClient _client;

    public AppState(Infrastructure.AppOptions options, IAgentClient client, bool isDemo)
    {
        Options = options;
        _client = client;
        IsDemo = isDemo;

        // 演示模式启动时也保留一个真实管道客户端，取消勾选“演示模式”后可以切回来。
        _pipeClient = isDemo ? new PipeAgentClient(options.AgentPipeName) : client;

        // 保护生命周期：登录激活（解锁盒子）/ 注销与退出停用（锁定盒子）。
        Protection = new ProtectionLifecycle(this);
    }

    /// <summary>保护生命周期协调器（激活/停用幂等、退出限时等待、失败原因如实保留）。</summary>
    public ProtectionLifecycle Protection { get; }

    /// <summary>命令行选项。</summary>
    public Infrastructure.AppOptions Options { get; }

    /// <summary>当前使用的 Agent 客户端；演示模式切换后指向 DemoAgentClient。</summary>
    public IAgentClient Client => _client;

    /// <summary>当前是否演示数据模式（顶栏与登录页据此显示明确标注）。</summary>
    public bool IsDemo { get; private set; }

    /// <summary>当前会话；登录前为 null。</summary>
    public LoginSession? Session { get; set; }

    /// <summary>上一次做连通性探测时 Agent 是否可用（登录窗口状态胶囊用）。</summary>
    public bool AgentReachable { get; set; }

    /// <summary>探测失败原因（展示给用户；成功时为 null）。</summary>
    public string? AgentError { get; set; }

    /// <summary>
    /// 正常启动时“驱动/密钥服务未就绪”的完整原因。登录页显示它并禁用登录按钮；
    /// 由 App 的启动检查写入，用户点“重试加载”时会更新。
    /// </summary>
    public string? StartupProtectionError { get; set; }

    /// <summary>自动化验收/开发联调跳过启动保护检查（正常用户启动为 false）。</summary>
    public bool SkipStartupProtection => Options.SkipStartupProtection;

    /// <summary>有没有真实管道客户端可用（--demo 启动时用于允许切回真实模式）。</summary>
    public bool HasPipeClient => _pipeClient is not null;

    /// <summary>切到演示数据实现（用户勾选“演示模式”且 Agent 不可用/主动选择时）。</summary>
    public void UseDemoClient()
    {
        if (IsDemo)
        {
            return;
        }

        IsDemo = true;
        _client = new DemoAgentClient();
    }

    /// <summary>切回真实管道客户端（取消勾选“演示模式”时）。</summary>
    public void UsePipeClient()
    {
        if (!IsDemo || _pipeClient is null)
        {
            return;
        }

        IsDemo = false;
        _client = _pipeClient;
    }

    /// <summary>当前有效管道名（演示模式只用于展示）。</summary>
    public string PipeName => Options.AgentPipeName ?? EncClicent.Contracts.ProductInfo.DefaultPipeName;
}
