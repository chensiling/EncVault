using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;

namespace EncClicent.Services;

/// <summary>
/// UI 访问 EncVault Agent 的唯一抽象。界面（含 ViewModel）只依赖本接口：
/// <list type="bullet">
///   <item><see cref="PipeAgentClient"/>：真实实现，经 Contracts 的命名管道客户端；</item>
///   <item><see cref="DemoAgentClient"/>：Agent 未连接时的演示数据实现。</item>
/// </list>
/// UI 不提权、不直接接触驱动，也不在本机做探测——所有状态都来自这里的回复。
/// </summary>
public interface IAgentClient : IAsyncDisposable
{
    /// <summary>实现说明，显示在界面连接状态里（例如“命名管道 EncVaultAgent-v1”）。</summary>
    string DisplayName { get; }

    /// <summary>是否为演示数据实现。界面据此显示“演示数据”告警胶囊。</summary>
    bool IsDemo { get; }

    /// <summary>连通性探测（登录窗口的连接状态胶囊、主窗口的刷新都走它）。</summary>
    Task<PingReply> PingAsync(CancellationToken cancellationToken);

    /// <summary>建立本地会话。</summary>
    Task<LoginSession> LoginAsync(LoginRequest request, CancellationToken cancellationToken);

    /// <summary>注销会话。</summary>
    Task LogoutAsync(string? userName, CancellationToken cancellationToken);

    /// <summary>取一次完整界面快照。</summary>
    Task<DashboardSnapshot> GetSnapshotAsync(CancellationToken cancellationToken);

    /// <summary>查询审计事件并校验哈希链。</summary>
    Task<AuditQueryResult> QueryAuditAsync(AuditQuery query, CancellationToken cancellationToken);

    /// <summary>提交应用准入申请（进入上传/验证/审批流水线）。</summary>
    Task<CreateApprovalReply> CreateApprovalAsync(CreateApprovalPayload payload, CancellationToken cancellationToken);

    /// <summary>对一条待审批申请做允许/拒绝决定。</summary>
    Task<DecideApprovalReply> DecideApprovalAsync(DecideApprovalPayload payload, CancellationToken cancellationToken);

    /// <summary>申请人撤销一条仍在进行中的审批申请。</summary>
    Task<CancelApprovalReply> CancelApprovalAsync(CancelApprovalPayload payload, CancellationToken cancellationToken);

    /// <summary>直接新增一条已授权应用（管理员操作）。</summary>
    Task<AddManagedAppReply> AddManagedAppAsync(AddManagedAppPayload payload, CancellationToken cancellationToken);

    /// <summary>移除一条已授权应用。</summary>
    Task<RemoveManagedAppReply> RemoveManagedAppAsync(RemoveManagedAppPayload payload, CancellationToken cancellationToken);

    /// <summary>设置保护根目录并重新渲染策略。</summary>
    Task<SetBoxRootsReply> SetBoxRootsAsync(SetBoxRootsPayload payload, CancellationToken cancellationToken);

    /// <summary>B21：设置文件级操作保护规则并重新渲染策略。</summary>

    /// <summary>修改租户/服务端地址/离线 TTL。</summary>
    Task<SetPreferencesReply> SetPreferencesAsync(SetPreferencesPayload payload, CancellationToken cancellationToken);

    /// <summary>立即重新渲染并下发策略。</summary>
    Task<RefreshPolicyReply> RefreshPolicyAsync(CancellationToken cancellationToken);

    /// <summary>
    /// 激活保护（解锁盒子）：由 Agent 确保驱动已安装并加载、启动密钥服务，并下发策略。
    /// 客户端在登录成功后调用；演示模式不会调用真实 Agent。
    /// </summary>
    Task<ProtectionActionReply> ActivateProtectionAsync(ProtectionActionRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// 停用保护（锁定盒子）：由 Agent 停止密钥服务，盒内加密文件全部 fail closed；
    /// 驱动保留加载，锁盒期间仍拒绝盒内明文写入。客户端在注销/退出时调用。
    /// </summary>
    Task<ProtectionActionReply> DeactivateProtectionAsync(ProtectionActionRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// 测试模式（--test）：开始驱动 ETL 录制。Agent 以管理员/SYSTEM 运行 wpr.exe；
    /// 失败时 Active=false，UI 必须阻止登录。
    /// </summary>
    Task<TestSessionReply> BeginTestSessionAsync(TestSessionRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// 测试模式（--test）：停止 ETL，把 .etl + 全部日志写入包内 log\session-&lt;stamp&gt;\。
    /// 客户端关闭时调用；Agent 退出时也会兜底调用（幂等）。
    /// </summary>
    Task<TestSessionReply> EndTestSessionAsync(TestSessionRequest request, CancellationToken cancellationToken);

    /// <summary>B13：本地管理员审批并签发一次性脱密 token。</summary>
    Task<CreateDecryptRequestReply> CreateDecryptRequestAsync(CreateDecryptRequestPayload payload, CancellationToken cancellationToken);

    /// <summary>B13：用一次性 token 执行脱密导出。</summary>
    Task<ExecuteDecryptExportReply> ExecuteDecryptExportAsync(ExecuteDecryptExportPayload payload, CancellationToken cancellationToken);
    /// <summary>查询服务端解密申请状态（UI 轮询）。</summary>
    Task<GetServerDecryptRequestReply> GetServerDecryptRequestAsync(GetServerDecryptRequestPayload payload, CancellationToken cancellationToken);

    /// <summary>
    /// 提交进程白名单申请：Agent 计算镜像 AppIdentity（SHA-256/签名者/版本）并登记待审批；
    /// 服务端通道接入后由 Agent 上传，管理员审批后签名下发。
    /// </summary>
    Task<SubmitWhitelistRequestReply> SubmitWhitelistRequestAsync(SubmitWhitelistRequestPayload payload, CancellationToken cancellationToken);


    /// <summary>读取本机登记的白名单申请及各自的进度。</summary>
    Task<IReadOnlyList<WhitelistRequestView>> GetWhitelistRequestsAsync(CancellationToken cancellationToken);
}
