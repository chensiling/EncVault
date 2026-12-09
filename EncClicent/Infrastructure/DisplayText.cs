using EncClicent.Contracts.Models;

namespace EncClicent.Infrastructure;

/// <summary>
/// 枚举 → 中文显示文本 / 颜色语义的统一映射。界面里所有枚举文本都从这里取，
/// 避免同一状态在不同页面出现两种叫法。
/// </summary>
public static class DisplayText
{
    /// <summary>角色。</summary>
    public static string Role(UserRole role) => role switch
    {
        UserRole.Approver => "审批员",
        UserRole.Administrator => "管理员",
        _ => "终端用户",
    };

    /// <summary>审计类别。</summary>
    public static string Category(AuditCategory category) => category switch
    {
        AuditCategory.Auth => "登录会话",
        AuditCategory.AppApproval => "应用准入",
        AuditCategory.FileAccess => "文件访问",
        AuditCategory.Decrypt => "脱密",
        AuditCategory.Policy => "策略",
        AuditCategory.Device => "设备",
        _ => "系统",
    };

    /// <summary>审计类别对应的图标资源键（用于 Path Data 绑定）。</summary>
    public static string CategoryIconKey(AuditCategory category) => category switch
    {
        AuditCategory.Auth => "IconUser",
        AuditCategory.AppApproval => "IconApps",
        AuditCategory.FileAccess => "IconFile",
        AuditCategory.Decrypt => "IconUnlock",
        AuditCategory.Policy => "IconShield",
        AuditCategory.Device => "IconDevice",
        _ => "IconInfo",
    };

    /// <summary>申请状态。</summary>
    public static string ApprovalStateText(ApprovalState state) => state switch
    {
        ApprovalState.Uploading => "上传中",
        ApprovalState.Verifying => "验证中",
        ApprovalState.PendingReview => "待审批",
        ApprovalState.Allowed => "已允许",
        ApprovalState.Denied => "已拒绝",
        ApprovalState.Expired => "已过期",
        _ => "未知",
    };

    /// <summary>申请状态的胶囊语义（success / warning / danger / info / neutral）。</summary>
    public static string ApprovalStatePill(ApprovalState state) => state switch
    {
        ApprovalState.Allowed => "success",
        ApprovalState.PendingReview => "warning",
        ApprovalState.Verifying => "info",
        ApprovalState.Uploading => "info",
        ApprovalState.Denied => "danger",
        ApprovalState.Expired => "neutral",
        _ => "neutral",
    };

    /// <summary>应用裁决。</summary>
    public static string Verdict(AppVerdict verdict) => verdict switch
    {
        AppVerdict.Allow => "允许",
        AppVerdict.Deny => "拒绝",
        AppVerdict.Review => "待审核",
        _ => "未知",
    };

    /// <summary>应用裁决的胶囊语义。</summary>
    public static string VerdictPill(AppVerdict verdict) => verdict switch
    {
        AppVerdict.Allow => "success",
        AppVerdict.Deny => "danger",
        AppVerdict.Review => "warning",
        _ => "neutral",
    };

    /// <summary>授权范围。</summary>
    public static string Scope(AccessScope scope) => scope == AccessScope.ReadOnly ? "只读" : "读写";

    /// <summary>策略来源。</summary>
    public static string Source(AppSource source) => source switch
    {
        AppSource.Default => "默认应用",
        AppSource.Temporary => "临时授权",
        _ => "显式授权",
    };

    /// <summary>默认应用安装状态。</summary>
    public static string InstallState(AppInstallState state) => state switch
    {
        AppInstallState.Installed => "已安装",
        AppInstallState.NotInstalled => "未安装",
        AppInstallState.Unreadable => "不可读",
        _ => "未知",
    };

    /// <summary>安装状态的胶囊语义。</summary>
    public static string InstallStatePill(AppInstallState state) => state switch
    {
        AppInstallState.Installed => "success",
        AppInstallState.NotInstalled => "warning",
        AppInstallState.Unreadable => "danger",
        _ => "neutral",
    };

    /// <summary>服务端形态。</summary>
    public static string ServerModeText(ServerMode mode) => mode switch
    {
        ServerMode.Remote => "远程服务端",
        ServerMode.Mock => "本地模拟服务",
        _ => "离线",
    };

    /// <summary>策略下发状态。</summary>
    public static string PolicyApplyStateText(PolicyApplyState state) => state switch
    {
        PolicyApplyState.Written => "已下发 · 驱动已生效",
        PolicyApplyState.WrittenNoKeyService => "已写入，等待密钥服务启动",
        PolicyApplyState.Error => "写入失败",
        _ => "未下发",
    };

    /// <summary>策略下发状态的胶囊语义。</summary>
    public static string PolicyApplyStatePill(PolicyApplyState state) => state switch
    {
        PolicyApplyState.Written => "success",
        PolicyApplyState.WrittenNoKeyService => "warning",
        PolicyApplyState.Error => "danger",
        _ => "neutral",
    };

    /// <summary>审计链状态文本。</summary>
    public static string ChainState(AuditChainState state) => state switch
    {
        AuditChainState.Valid => "哈希链完整",
        AuditChainState.Broken => "哈希链断链",
        AuditChainState.Empty => "暂无审计事件",
        _ => "链状态未知",
    };

    /// <summary>审计链状态的胶囊语义。</summary>
    public static string ChainStatePill(AuditChainState state) => state switch
    {
        AuditChainState.Valid => "success",
        AuditChainState.Broken => "danger",
        AuditChainState.Empty => "neutral",
        _ => "warning",
    };

    /// <summary>审批/操作结果文本的颜色语义（成功 / 拒绝 / 待处理 / 失败）。</summary>
    public static string ResultPill(string? result) => result switch
    {
        "成功" => "success",
        "允许" => "success",
        "拒绝" => "danger",
        "失败" => "danger",
        "待审批" => "warning",
        "待处理" => "warning",
        _ => "neutral",
    };

    /// <summary>取对象名的最短可读形式：路径取文件名。</summary>
    public static string Shorten(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "—";
        }

        var text = value.Trim();
        if (text.Length <= maxLength)
        {
            return text;
        }

        return text[..Math.Max(1, maxLength - 1)] + "…";
    }

    /// <summary>盒子初始化/存量明文扫描状态文本。</summary>
    public static string BoxSweepStateText(BoxSweepState state) => state switch
    {
        BoxSweepState.Closed => "盒子关闭",
        BoxSweepState.Preparing => "初始化中",
        BoxSweepState.Sweeping => "扫描中",
        BoxSweepState.Active => "已保护",
        BoxSweepState.Degraded => "保护异常",
        BoxSweepState.Locked => "已锁定",
        _ => "状态未知",
    };

    /// <summary>盒子初始化状态的颜色语义。</summary>
    public static string BoxSweepPill(BoxSweepState state) => state switch
    {
        BoxSweepState.Active => "success",
        BoxSweepState.Preparing or BoxSweepState.Sweeping => "warning",
        BoxSweepState.Degraded => "danger",
        BoxSweepState.Locked => "warning",
        _ => "neutral",
    };
    /// <summary>SHA-256 展示：前 16 位 + 省略号。</summary>
    public static string ShortHash(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash))
        {
            return "—";
        }

        var value = hash.Trim();
        return value.Length <= 16 ? value : value[..16] + "…";
    }
}
