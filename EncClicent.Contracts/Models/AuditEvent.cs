using System.Text.Json.Serialization;

namespace EncClicent.Contracts.Models;

/// <summary>
/// 一条审计事件（Doc 12.10 第 12 条、Doc 12.9.2 audit_events）。
/// 落盘为 append-only 的 JSONL，并且每条事件带前一条的哈希，形成哈希链：
/// 删除/篡改中间一条会在下一次校验时暴露。生产环境还会把链头锚定到服务端，
/// 那是服务端接入后的工作；本地这一层是 MVP 就能验证的部分。
/// </summary>
public sealed class AuditEvent
{
    /// <summary>全局递增序号，从 1 开始。</summary>
    public long Sequence { get; set; }

    /// <summary>事件 ID（GUID 字符串）。</summary>
    public string Id { get; set; } = "";

    /// <summary>事件时间（UTC）。</summary>
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>事件大类。</summary>
    public AuditCategory Category { get; set; }

    /// <summary>动作（中文短句，例如 "应用准入申请"、"策略下发"）。</summary>
    public string Action { get; set; } = "";

    /// <summary>操作者：用户名、管理员用户名，或 "自动验证"。</summary>
    public string Actor { get; set; } = "";

    /// <summary>设备 ID。</summary>
    public string DeviceId { get; set; } = "";

    /// <summary>对象：应用名、文件路径、盒子根目录等。</summary>
    public string Target { get; set; } = "";

    /// <summary>结果：成功 / 拒绝 / 待审批 / 失败。</summary>
    public string Result { get; set; } = "";

    /// <summary>补充说明（JSON 或其他自由文本）。</summary>
    public string Detail { get; set; } = "";

    /// <summary>前一条事件的哈希（十六进制）；第一条为空串。</summary>
    public string PrevHash { get; set; } = "";

    /// <summary>本条事件的哈希（十六进制）。</summary>
    public string Hash { get; set; } = "";

    /// <summary>面向界面的一行摘要。</summary>
    [JsonIgnore]
    public string Summary =>
        string.IsNullOrWhiteSpace(Target) ? Action : $"{Action} · {Target}";

    /// <summary>本地时间的短格式，界面列表用。</summary>
    [JsonIgnore]
    public string TimeText => TimestampUtc.ToLocalTime().ToString("MM-dd HH:mm:ss");
}

/// <summary>审计查询结果。</summary>
public sealed class AuditQueryResult
{
    /// <summary>按时间倒序的事件（最新在前）。</summary>
    public List<AuditEvent> Events { get; set; } = new();

    /// <summary>链校验结果。</summary>
    public AuditChainState ChainState { get; set; } = AuditChainState.Unknown;

    /// <summary>链校验的说明（例如 "已校验 128 条，链完整" 或断点序号）。</summary>
    public string ChainMessage { get; set; } = "";

    /// <summary>扫描过的总事件数。</summary>
    public int TotalScanned { get; set; }
}
