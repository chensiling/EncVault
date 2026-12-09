namespace EncClicent.Contracts.Models;

/// <summary>服务端对应用身份给出的裁决（Doc 12.4.3）。</summary>
public enum AppVerdict
{
    /// <summary>还没有决策。</summary>
    Unknown = 0,

    /// <summary>允许：命中默认应用，或服务端验证后放行。</summary>
    Allow = 1,

    /// <summary>拒绝：服务端明确拒绝，或验证失败。</summary>
    Deny = 2,

    /// <summary>需要人工审核。</summary>
    Review = 3,
}

/// <summary>应用打开状态机的状态（Doc 12.5.8）。</summary>
public enum ApprovalState
{
    Unknown = 0,
    Uploading = 1,
    Verifying = 2,
    PendingReview = 3,
    Allowed = 4,
    Denied = 5,
    Expired = 6,
}

/// <summary>审计事件大类（Doc 12.10 第 12 条要求全覆盖）。</summary>
public enum AuditCategory
{
    /// <summary>登录/会话。</summary>
    Auth = 0,

    /// <summary>应用准入：申请、上传、验证、决策。</summary>
    AppApproval = 1,

    /// <summary>加密文件的打开/拒绝。</summary>
    FileAccess = 2,

    /// <summary>脱密申请与授权。</summary>
    Decrypt = 3,

    /// <summary>策略变更与下发。</summary>
    Policy = 4,

    /// <summary>设备/Agent 自身状态。</summary>
    Device = 5,

    /// <summary>系统级错误或诊断。</summary>
    System = 6,
}

/// <summary>授权范围。当前驱动按进程放行读写，只读范围先记录在客户端策略里（Doc 12.6.2）。</summary>
public enum AccessScope
{
    ReadOnly = 0,
    ReadWrite = 1,
}

/// <summary>策略条目的来源（Doc 12.6.2）。</summary>
public enum AppSource
{
    /// <summary>服务端预置的默认应用。</summary>
    Default = 0,

    /// <summary>用户/管理员显式提交并获批。</summary>
    Explicit = 1,

    /// <summary>临时授权，带过期时间。</summary>
    Temporary = 2,
}

/// <summary>客户端界面上用户选择的角色（MVP 本地登录用；真实 OIDC 登录后由服务端返回）。</summary>
public enum UserRole
{
    /// <summary>终端用户：能申请，不能审批。</summary>
    User = 0,

    /// <summary>审批员：能处理待审批应用。</summary>
    Approver = 1,

    /// <summary>管理员：能审批、改盒子范围、改服务端配置。</summary>
    Administrator = 2,
}

/// <summary>服务端连接形态。MVP 阶段默认是本地模拟服务（Mock）。</summary>
public enum ServerMode
{
    /// <summary>未配置服务端，也不可用。</summary>
    Offline = 0,

    /// <summary>内置本地模拟服务：默认应用、决策、离线 TTL 都由本地演示数据提供。</summary>
    Mock = 1,

    /// <summary>远程服务端（Doc 12 的 gRPC/HTTPS 形态，尚未接入）。</summary>
    Remote = 2,
}

/// <summary>策略文件下发状态。</summary>
public enum PolicyApplyState
{
    Unknown = 0,

    /// <summary>策略文件已写入，EncService 在运行，预计 1 秒内下发到驱动。</summary>
    Written = 1,

    /// <summary>策略文件已写入，但 EncService 未运行；服务启动时会读取。</summary>
    WrittenNoKeyService = 2,

    /// <summary>写入失败。</summary>
    Error = 3,
}

/// <summary>审计链校验结果。</summary>
public enum AuditChainState
{
    Unknown = 0,
    Valid = 1,
    Broken = 2,
    Empty = 3,
}

/// <summary>应用在设备上的安装/可用状态（默认应用列表用）。</summary>
public enum AppInstallState
{
    Unknown = 0,
    Installed = 1,
    NotInstalled = 2,
    Unreadable = 3,
}
