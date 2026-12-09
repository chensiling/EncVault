namespace EncClicent.Contracts.Models;

/// <summary>
/// 一次本地会话。MVP 没有 OIDC 服务端，登录由 UI 收集用户名/租户/角色，
/// 交给 Agent 记录到会话状态（Agent 同时用管道客户端的 Windows 令牌判断
/// 真实管理员权限，本地角色不能把非管理员变成管理员）。真正接入 OIDC 后，
/// 角色改由服务端签发的 token 声明决定，本对象形状不变。
/// </summary>
public sealed class LoginSession
{
    /// <summary>用户名。</summary>
    public string UserName { get; set; } = "";

    /// <summary>租户 ID。</summary>
    public string TenantId { get; set; } = "";

    /// <summary>角色。</summary>
    public UserRole Role { get; set; } = UserRole.User;

    /// <summary>是否管理员（Agent 按 Windows 令牌核实后的结论）。</summary>
    public bool IsWindowsAdmin { get; set; }

    /// <summary>登录时间（UTC）。</summary>
    public DateTimeOffset LoginUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>是否开发模式登录。</summary>
    public bool DevMode { get; set; }

    /// <summary>登录结果说明，UI 显示。</summary>
    public string Message { get; set; } = "";

    /// <summary>是否有权处理审批。</summary>
    public bool CanApprove => Role is UserRole.Approver or UserRole.Administrator;

    /// <summary>是否有权修改设备级配置。</summary>
    public bool CanConfigure => Role == UserRole.Administrator;
}
