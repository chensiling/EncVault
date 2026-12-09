using System.Text.Json.Serialization;

namespace EncClicent.Contracts.Models;

/// <summary>
/// UI 的一次性快照：Agent 在一个请求里把界面要显示的全部状态打包返回。
/// 这样 UI 的每个页面只依赖一次调用，轮询也只有一个请求，不会出现
/// 页面之间看到不同时刻的数据。
/// </summary>
public sealed class DashboardSnapshot
{
    /// <summary>设备/服务状态。</summary>
    public DeviceStatus Status { get; set; } = new();

    /// <summary>当前生效的盒子策略。</summary>
    public PolicyView Policy { get; set; } = new();

    /// <summary>盒子初始化/存量明文扫描状态（EncService 上报，UI 不自行探测）。</summary>
    public BoxSweepView BoxSweep { get; set; } = new();

    /// <summary>默认应用（服务端策略，只读）。</summary>
    public List<DefaultAppView> DefaultApps { get; set; } = new();

    /// <summary>已授权/已拒绝的应用。</summary>
    public List<ManagedApp> ManagedApps { get; set; } = new();

    /// <summary>申请与审批记录（含刚提交的）。</summary>
    public List<ApprovalRequest> Approvals { get; set; } = new();

    /// <summary>最近审计事件（升序或降序由 Agent 约定：这里约定最新在前，最多 200 条）。</summary>
    public AuditQueryResult RecentAudit { get; set; } = new();

    /// <summary>B14：最近驱动拒绝/状态事件（最新在前，最多 20 条）。</summary>
    public List<BoxDenialEvent> RecentDenials { get; set; } = new();

    /// <summary>B22-2c：最近盒内文件操作记录（最新在前，最多 20 条）。</summary>
    public List<BoxFileOperationEvent> RecentFileOperations { get; set; } = new();

    /// <summary>真实服务端的只读状态（未配置时为 unconfigured）。</summary>
    public ServerView Server { get; set; } = new();

    /// <summary>Agent 本地配置。</summary>
    public AgentConfig Config { get; set; } = new();

    /// <summary>当前服务端策略快照。</summary>
    public PolicySnapshot? ServerPolicy { get; set; }

    /// <summary>当前会话（可能为空：未登录时 UI 仍可看状态）。</summary>
    public LoginSession? Session { get; set; }

    /// <summary>快照生成时间（UTC）。</summary>
    public DateTimeOffset GeneratedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Agent 版本。</summary>
    public string AgentVersion { get; set; } = ProductInfo.Version;

    /// <summary>待处理审批数（上传中/验证中/待审批）。</summary>
    [JsonIgnore]
    public int PendingApprovalCount => Approvals.Count(a => a.IsInProgress);

    /// <summary>当前允许的应用数。</summary>
    [JsonIgnore]
    public int AllowedAppCount => ManagedApps.Count(a => a.IsActive);

    /// <summary>默认应用中已安装的数量。</summary>
    [JsonIgnore]
    public int InstalledDefaultAppCount => DefaultApps.Count(a => a.IsInstalled);
}
