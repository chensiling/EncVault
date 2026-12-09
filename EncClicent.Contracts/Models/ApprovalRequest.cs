namespace EncClicent.Contracts.Models;

/// <summary>
/// 一次应用准入申请/审批记录（Doc 12.5.8 状态机）。
/// 由 Agent 创建并推进状态，UI 只做展示和"允许/拒绝"操作。
/// </summary>
public sealed class ApprovalRequest
{
    /// <summary>申请 ID（GUID 字符串）。</summary>
    public string RequestId { get; set; } = "";

    /// <summary>申请时间（UTC）。</summary>
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTimeOffset UpdatedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>应用身份（创建时计算一次并缓存）。</summary>
    public AppIdentity Identity { get; set; } = new();

    /// <summary>发起申请的加密文件路径（可为空：用户主动预申请）。</summary>
    public string? FilePath { get; set; }

    /// <summary>申请时请求的授权范围。</summary>
    public AccessScope RequestedScope { get; set; } = AccessScope.ReadWrite;

    /// <summary>申请理由（用户填写）。</summary>
    public string Reason { get; set; } = "";

    /// <summary>当前状态。</summary>
    public ApprovalState State { get; set; } = ApprovalState.Unknown;

    /// <summary>面向界面的状态说明，例如 "正在上传样本"。</summary>
    public string StatusText { get; set; } = "";

    /// <summary>进度 0-100，仅上传/验证阶段有意义。</summary>
    public int Progress { get; set; }

    /// <summary>落到服务端的决策 ID。</summary>
    public string? DecisionId { get; set; }

    /// <summary>裁决原因（拒绝理由、复核备注等）。</summary>
    public string VerdictReason { get; set; } = "";

    /// <summary>处理人（审批人用户名；自动决策时是 "自动验证"）。</summary>
    public string Operator { get; set; } = "";

    /// <summary>进程 PID（如果申请来自驱动上报的打开拒绝事件；MVP 可能为空）。</summary>
    public string? ProcessId { get; set; }

    /// <summary>进程启动 key（Doc 12.5.6 TOCTOU 绑定用；MVP 可能为空）。</summary>
    public string? ProcessStartKey { get; set; }

    /// <summary>是否还在进行中（UI 用）。</summary>
    public bool IsInProgress =>
        State is ApprovalState.Uploading or ApprovalState.Verifying or ApprovalState.PendingReview;

    /// <summary>是否已有终态（UI 用）。</summary>
    public bool IsFinal => State is ApprovalState.Allowed or ApprovalState.Denied or ApprovalState.Expired;
}
