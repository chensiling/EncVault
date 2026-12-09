using System.Text.Json.Serialization;

namespace EncClicent.Contracts.Models;

/// <summary>审计查询条件（UI → Agent）。</summary>
public sealed class AuditQuery
{
    /// <summary>按类别过滤；null 表示全部。</summary>
    public AuditCategory? Category { get; set; }

    /// <summary>关键字（动作/对象/操作者/详情，大小写不敏感）。</summary>
    public string? Search { get; set; }

    /// <summary>起始时间（UTC）；null 表示不限。</summary>
    public DateTimeOffset? FromUtc { get; set; }

    /// <summary>最多返回多少条（最新优先）。</summary>
    public int Take { get; set; } = 200;
}

/// <summary>应用准入摘要（仪表盘用）。</summary>
public sealed class ApprovalSummary
{
    public int Pending { get; set; }
    public int Uploading { get; set; }
    public int Verifying { get; set; }
    public int AllowedToday { get; set; }
    public int DeniedToday { get; set; }

    [JsonIgnore]
    public int InProgress => Uploading + Verifying + Pending;
}
