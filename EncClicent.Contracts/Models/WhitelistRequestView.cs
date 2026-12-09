namespace EncClicent.Contracts.Models;

/// <summary>
/// 一条进程白名单申请的进度视图（2026-11-15 需求：每个申请都要有独立进度）。
///
/// 进度：提交申请（1/4）→ 服务端审批（2/4）→ 签名下发（3/4）→ 驱动生效（4/4）。
/// 申请先停在"等待服务端审批"，由服务端/Agent 更新真实状态。
/// </summary>
public sealed class WhitelistRequestView
{
    /// <summary>本地请求 ID（服务端接入后作为上传幂等键）。</summary>
    public string RequestId { get; set; } = "";

    /// <summary>进程镜像文件名，例如 notepad.exe。</summary>
    public string ProcessName { get; set; } = "";

    /// <summary>应用显示名（优先产品名）。</summary>
    public string DisplayName { get; set; } = "";

    /// <summary>镜像完整路径。</summary>
    public string ImagePath { get; set; } = "";

    /// <summary>镜像 SHA-256 短形式。</summary>
    public string Sha256Short { get; set; } = "";

    /// <summary>申请理由。</summary>
    public string Reason { get; set; } = "";

    /// <summary>提交时间。</summary>
    public DateTimeOffset SubmittedUtc { get; set; }

    /// <summary>状态键：pending_server_review / approved / signature_delivered / active / rejected。</summary>
    public string State { get; set; } = "pending_server_review";

    /// <summary>状态文本（界面直接显示）。</summary>
    public string StateText { get; set; } = "等待服务端审批";

    /// <summary>当前进度说明，例如“第 1/4 步 · 等待服务端审批”。</summary>
    public string StageText { get; set; } = "第 1/4 步 · 等待服务端审批";

    /// <summary>进度百分比（25 / 50 / 75 / 100）。</summary>
    public int ProgressPercent { get; set; } = 25;

    /// <summary>状态胶囊语义（success / info / warning / danger），StatusPill 的 Tag。</summary>
    public string StatePill => State switch
    {
        "active" => "success",
        "approved" or "signature_delivered" => "info",
        "rejected" => "danger",
        _ => "warning",
    };

    /// <summary>提交时间（本地显示）。</summary>
    public string SubmittedText => SubmittedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");

    /// <summary>悬停提示。</summary>
    public string ToolTip =>
        $"请求：{RequestId}\n进程：{ImagePath}\nSHA-256：{Sha256Short}\n状态：{StateText}\n提交：{SubmittedText}";
}
