using EncClicent.Contracts.Models;

namespace EncClicent.Contracts.Ipc;

// 每个命令的强类型载荷。Agent 与 UI 引用同一组类，序列化格式天然一致。

/// <summary>Ping 请求。</summary>
public sealed class PingRequest
{
    public string? ClientVersion { get; set; }
}

/// <summary>Ping 回复。</summary>
public sealed class PingReply
{
    public string AgentVersion { get; set; } = ProductInfo.Version;
    public DateTimeOffset AgentUtc { get; set; } = DateTimeOffset.UtcNow;
    public int ProtocolVersion { get; set; } = ProductInfo.PipeProtocolVersion;
    public string PipeName { get; set; } = ProductInfo.DefaultPipeName;
    public string AgentMode { get; set; } = "console";
    public bool DevMode { get; set; }
}

/// <summary>登录请求（MVP 本地登录）。</summary>
public sealed class LoginRequest
{
    public string UserName { get; set; } = "";
    public string TenantId { get; set; } = "";
    public UserRole Role { get; set; } = UserRole.User;
}

/// <summary>登录回复。</summary>
public sealed class LoginReply
{
    public LoginSession Session { get; set; } = new();
    public DashboardSnapshot? Snapshot { get; set; }
}

/// <summary>注销请求。</summary>
public sealed class LogoutRequest
{
    public string? UserName { get; set; }
}

/// <summary>注销回复。</summary>
public sealed class LogoutReply
{
    public bool LoggedOut { get; set; }
    public string Message { get; set; } = "";
}

/// <summary>快照回复。</summary>
public sealed class SnapshotReply
{
    public DashboardSnapshot Snapshot { get; set; } = new();
}

/// <summary>审计查询回复。</summary>
public sealed class AuditQueryReply
{
    public AuditQueryResult Result { get; set; } = new();
}

/// <summary>创建应用准入申请。</summary>
public sealed class CreateApprovalPayload
{
    /// <summary>应用镜像的 DOS 路径（用户选择或驱动上报）。</summary>
    public string ImagePath { get; set; } = "";

    /// <summary>申请的授权范围。</summary>
    public AccessScope Scope { get; set; } = AccessScope.ReadWrite;

    /// <summary>申请理由。</summary>
    public string Reason { get; set; } = "";

    /// <summary>触发申请的加密文件路径（可空）。</summary>
    public string? FilePath { get; set; }

    /// <summary>申请人（会话用户名）。</summary>
    public string? RequestedBy { get; set; }
}

/// <summary>创建申请回复。</summary>
public sealed class CreateApprovalReply
{
    public ApprovalRequest Request { get; set; } = new();
    public string Message { get; set; } = "";
}

/// <summary>审批决定。</summary>
public sealed class DecideApprovalPayload
{
    public string RequestId { get; set; } = "";
    public bool Approve { get; set; }
    public AccessScope Scope { get; set; } = AccessScope.ReadWrite;
    public string Reason { get; set; } = "";
    public string? OperatorName { get; set; }
}

/// <summary>审批决定回复。</summary>
public sealed class DecideApprovalReply
{
    public ApprovalRequest Request { get; set; } = new();
    public ManagedApp? App { get; set; }
    public string Message { get; set; } = "";
}

/// <summary>申请人撤销进行中的审批申请。</summary>
public sealed class CancelApprovalPayload
{
    public string RequestId { get; set; } = "";
    public string? OperatorName { get; set; }
}

public sealed class CancelApprovalReply
{
    public ApprovalRequest Request { get; set; } = new();
    public string Message { get; set; } = "";
}

/// <summary>直接添加已授权应用。</summary>
public sealed class AddManagedAppPayload
{
    public string ImagePath { get; set; } = "";
    public AccessScope Scope { get; set; } = AccessScope.ReadWrite;
    public string Reason { get; set; } = "";
    public string? OperatorName { get; set; }
}

/// <summary>直接添加已授权应用的回复：可能直接生效，也可能转为待审批。</summary>
public sealed class AddManagedAppReply
{
    public AppVerdict Verdict { get; set; } = AppVerdict.Unknown;
    public ManagedApp? App { get; set; }
    public ApprovalRequest? Request { get; set; }
    public string Message { get; set; } = "";
}

/// <summary>移除已授权应用。</summary>
public sealed class RemoveManagedAppPayload
{
    public string DecisionId { get; set; } = "";
    public string? OperatorName { get; set; }
}

/// <summary>移除已授权应用的回复。</summary>
public sealed class RemoveManagedAppReply
{
    public bool Removed { get; set; }
    public string Message { get; set; } = "";
}

/// <summary>设置保护根目录（DOS 路径列表，空列表表示关闭盒子）。</summary>
public sealed class SetBoxRootsPayload
{
    public List<string> DosPaths { get; set; } = new();
    public string? OperatorName { get; set; }
}

/// <summary>设置保护根目录的回复。</summary>
public sealed class SetBoxRootsReply
{
    public PolicyView Policy { get; set; } = new();

    /// <summary>设置根目录后的盒子初始化状态（可能刚进入 Sweeping）。</summary>
    public BoxSweepView BoxSweep { get; set; } = new();

    public string Message { get; set; } = "";
}


/// <summary>修改客户端偏好。</summary>
public sealed class SetPreferencesPayload
{
    public string TenantId { get; set; } = "";
    public string ServerUrl { get; set; } = "";

    /// <summary>服务端 HTTPS 证书 DER SHA-256（十六进制）；空=使用系统链校验。</summary>
    public string ServerCertPin { get; set; } = "";

    /// <summary>设备注册码；空=不自动注册。</summary>
    public string ServerEnrollCode { get; set; } = "";

    /// <summary>服务端模式下是否启用文件下发。</summary>
    public bool ServerDeliveryEnabled { get; set; } = true;

    public int OfflineTtlHours { get; set; } = 24;
    public string? OperatorName { get; set; }
}

/// <summary>服务器只读摘要回复。</summary>
public sealed class ServerSummaryReply
{
    public ServerView Server { get; set; } = new();
}

/// <summary>修改客户端偏好的回复。</summary>
public sealed class SetPreferencesReply
{
    public AgentConfig Config { get; set; } = new();
    public string Message { get; set; } = "";
}

/// <summary>重新渲染策略的回复。</summary>
public sealed class RefreshPolicyReply
{
    public PolicyView Policy { get; set; } = new();

    /// <summary>刷新策略后盒子初始化状态（用于 UI 立即显示“正在重扫”）。</summary>
    public BoxSweepView BoxSweep { get; set; } = new();

    public string Message { get; set; } = "";
}

/// <summary>激活/停用保护（生命周期）请求。</summary>
public sealed class ProtectionActionRequest
{
    /// <summary>操作者（会话用户名），写审计用。</summary>
    public string? OperatorName { get; set; }
}

/// <summary>激活/停用保护的回复。</summary>
public sealed class ProtectionActionReply
{
    /// <summary>动作是否成功。</summary>
    public bool Success { get; set; }

    /// <summary>动作完成后保护是否处于激活（盒子解锁）状态。</summary>
    public bool Armed { get; set; }

    /// <summary>可读结果/失败原因。</summary>
    public string Message { get; set; } = "";

    /// <summary>动作后的设备/驱动/密钥服务状态。</summary>
    public DeviceStatus Status { get; set; } = new();

    /// <summary>动作后的策略视图（含白名单 trusted、盒子根目录）。</summary>
    public PolicyView Policy { get; set; } = new();
}

/// <summary>B13 脱密申请：本地管理员审批并签发一次性 token。</summary>
public sealed class CreateDecryptRequestPayload
{
    public string SourcePath { get; set; } = "";
    public string DestinationPath { get; set; } = "";
    public string Reason { get; set; } = "";
}

public sealed class CreateDecryptRequestReply
{
    public string Token { get; set; } = "";
    public long ExpiresUnix { get; set; }
    public string SourcePath { get; set; } = "";
    public string DestinationPath { get; set; } = "";
    public string Message { get; set; } = "";

    /// <summary>服务端解密申请 ID；空=本地 token 流程（未配置服务器）。</summary>
    public string ServerRequestId { get; set; } = "";

    /// <summary>服务端申请状态：pending/approved/rejected/used。</summary>
    public string ServerState { get; set; } = "";

    /// <summary>true=必须等服务端批准后才能导出。</summary>
    public bool RequiresServerApproval { get; set; }
}

/// <summary>查询服务端解密申请的请求/回复。</summary>
public sealed class GetServerDecryptRequestPayload
{
    public string RequestId { get; set; } = "";
}

public sealed class ServerDecryptRequestView
{
    public string RequestId { get; set; } = "";
    public string SourcePath { get; set; } = "";
    public string DestinationPath { get; set; } = "";
    public string RequestedBy { get; set; } = "";
    public string Reason { get; set; } = "";
    public string State { get; set; } = "";
    public string CreatedUtc { get; set; } = "";
    public string DecidedUtc { get; set; } = "";
}

public sealed class GetServerDecryptRequestReply
{
    public ServerDecryptRequestView Request { get; set; } = new();
    public string Message { get; set; } = "";

    /// <summary>服务端批准后签发的本地一次性 token；pending/rejected 为空。</summary>
    public string Token { get; set; } = "";

    /// <summary>token 过期时间（Unix 秒）。</summary>
    public long ExpiresUnix { get; set; }
}

/// <summary>进程白名单申请：提交一个待服务端审批的进程镜像。</summary>
public sealed class SubmitWhitelistRequestPayload
{
    /// <summary>进程镜像的 DOS 路径（用户选择）。</summary>
    public string ImagePath { get; set; } = "";

    /// <summary>申请理由（写入审计与审批记录）。</summary>
    public string Reason { get; set; } = "";

    /// <summary>申请人（缺省用当前会话用户）。</summary>
    public string? RequestedBy { get; set; }
}

/// <summary>白名单申请回复：Agent 已计算镜像身份并登记待审批。</summary>
public sealed class SubmitWhitelistRequestReply
{
    /// <summary>本地请求 ID（服务端接入后作为上传幂等键）。</summary>
    public string RequestId { get; set; } = "";

    /// <summary>状态：pending_server_review（等待服务端审批）。</summary>
    public string State { get; set; } = "pending_server_review";

    /// <summary>Agent 计算的镜像内容身份（SHA-256/签名者/版本/路径）。</summary>
    public AppIdentity Identity { get; set; } = new();

    /// <summary>提交时间（UTC）。</summary>
    public DateTimeOffset SubmittedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>可读结果说明。</summary>
    public string Message { get; set; } = "";
}

/// <summary>白名单申请列表回复（每个申请带独立进度）。</summary>
public sealed class WhitelistRequestListReply
{
    public List<WhitelistRequestView> Requests { get; set; } = new();
}

/// <summary>B13 脱密导出：用一次性 token 调用 EncService 解包写明文。</summary>
public sealed class ExecuteDecryptExportPayload
{
    public string SourcePath { get; set; } = "";
    public string DestinationPath { get; set; } = "";
    public string Token { get; set; } = "";
    public string Reason { get; set; } = "";

    /// <summary>服务端已批准的申请 ID；非空时 Agent 先向服务端确认批准。</summary>
    public string ServerRequestId { get; set; } = "";
}

public sealed class ExecuteDecryptExportReply
{
    public bool Exported { get; set; }
    public string SourcePath { get; set; } = "";
    public string DestinationPath { get; set; } = "";
    public string PlainSha256 { get; set; } = "";
    public string Message { get; set; } = "";
}

/// <summary>测试模式 ETL 会话请求/回复。</summary>
public sealed class TestSessionRequest
{
    public string? OperatorName { get; set; }
}

/// <summary>ETL 会话状态：Active=true 表示正在录制；End 后 Active=false 且 EtlPath 指向文件。</summary>
public sealed class TestSessionReply
{
    public bool Active { get; set; }
    public string SessionDirectory { get; set; } = "";
    public string EtlPath { get; set; } = "";
    public string Message { get; set; } = "";
}

