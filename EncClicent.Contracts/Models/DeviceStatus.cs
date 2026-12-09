namespace EncClicent.Contracts.Models;

/// <summary>
/// 设备与运行环境状态（Doc 12.11.2 第 1 条：UI 要显示设备状态）。
/// 由 Agent 在每个快照里现场探测，UI 不做任何本机探测（UI 不提权、不直接接触驱动）。
/// </summary>
public sealed class DeviceStatus
{
    /// <summary>设备 ID（首次运行由 Agent 生成并持久化）。</summary>
    public string DeviceId { get; set; } = "";

    /// <summary>计算机名。</summary>
    public string DeviceName { get; set; } = "";

    /// <summary>操作系统描述。</summary>
    public string OsDescription { get; set; } = "";

    /// <summary>Agent 版本。</summary>
    public string AgentVersion { get; set; } = "";

    /// <summary>本次探测时间（UTC）。</summary>
    public DateTimeOffset ProbedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>驱动服务是否已安装（SCM 中存在 DrvEncVault）。</summary>
    public bool DriverInstalled { get; set; }

    /// <summary>驱动是否处于运行状态（FltMgr 已加载）。</summary>
    public bool DriverRunning { get; set; }

    /// <summary>驱动服务状态文本（SERVICE_RUNNING 等），未安装时为空。</summary>
    public string DriverStateText { get; set; } = "";

    /// <summary>密钥服务 EncService.exe 是否在运行。</summary>
    public bool KeyServiceRunning { get; set; }

    /// <summary>密钥服务进程 ID；未运行时为 0。</summary>
    public int KeyServiceProcessId { get; set; }

    /// <summary>策略文件是否存在。</summary>
    public bool PolicyFilePresent { get; set; }

    /// <summary>策略文件最后写入时间（UTC）。</summary>
    public DateTimeOffset? PolicyFileTimeUtc { get; set; }

    /// <summary>服务端可达性（MVP：本地模拟服务恒为 true，远程未接入时为 false）。</summary>
    public bool ServerReachable { get; set; }

    /// <summary>服务端形态。</summary>
    public ServerMode ServerMode { get; set; } = ServerMode.Mock;

    /// <summary>服务端地址（远程时显示）；模拟模式为空。</summary>
    public string ServerEndpoint { get; set; } = "";

    /// <summary>Agent 以什么形态运行：console / service。</summary>
    public string AgentMode { get; set; } = "console";

    /// <summary>当前调用者是否为管理员（Agent 按管道客户端令牌判断，供 UI 显示）。</summary>
    public bool CallerIsAdmin { get; set; }

    /// <summary>Agent 数据目录。</summary>
    public string DataDirectory { get; set; } = "";

    /// <summary>管道名。</summary>
    public string PipeName { get; set; } = "";

    /// <summary>
    /// 客户端是否已激活保护（驱动已加载 + 密钥服务已启动 = 盒子解锁）。
    /// 客户端启动时由 Agent 自动激活，客户端退出后自动停用（盒子锁定）。
    /// </summary>
    public bool ProtectionArmed { get; set; }

    /// <summary>保护生命周期是否由客户端/Agent 管理（可自动安装/加载驱动、启停密钥服务）。</summary>
    public bool ProtectionManaged { get; set; } = true;

    /// <summary>保护状态说明（给 UI 直接显示，例如"盒子已解锁"或失败原因）。</summary>
    public string ProtectionMessage { get; set; } = "";

    /// <summary>驱动 + 密钥服务 + 策略都就绪。</summary>
    public bool IsProtectionHealthy => DriverRunning && KeyServiceRunning;
}
