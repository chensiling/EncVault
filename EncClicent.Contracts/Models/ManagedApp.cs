namespace EncClicent.Contracts.Models;

/// <summary>
/// 一条已生效的应用准入策略（Doc 12.6.2 policy_entry）。
/// 客户端本地缓存的是"服务端签名决策 + 本地应用身份"的组合；MVP 的决策
/// 由本地模拟服务签发，字段形状与真实服务端一致。
/// </summary>
public sealed class ManagedApp
{
    /// <summary>决策 ID（服务端签发）。</summary>
    public string DecisionId { get; set; } = "";

    /// <summary>应用身份。</summary>
    public AppIdentity Identity { get; set; } = new();

    /// <summary>裁决。</summary>
    public AppVerdict Verdict { get; set; } = AppVerdict.Unknown;

    /// <summary>授权范围。</summary>
    public AccessScope Scope { get; set; } = AccessScope.ReadWrite;

    /// <summary>来源：默认应用 / 显式允许 / 临时授权。</summary>
    public AppSource Source { get; set; } = AppSource.Explicit;

    /// <summary>创建时间（UTC）。</summary>
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>过期时间；null 表示不过期。</summary>
    public DateTimeOffset? ExpiresUtc { get; set; }

    /// <summary>下发该条目的策略版本。</summary>
    public long PolicyVersion { get; set; }

    /// <summary>审批人/操作者。</summary>
    public string Operator { get; set; } = "";

    /// <summary>批准理由或拒绝原因。</summary>
    public string Reason { get; set; } = "";

    /// <summary>是否仍有效（未过期且裁决为 allow）。</summary>
    public bool IsActive =>
        Verdict == AppVerdict.Allow &&
        (ExpiresUtc is null || ExpiresUtc > DateTimeOffset.UtcNow);
}
