namespace EncClicent.Contracts.Models;

/// <summary>
/// 服务端下发的策略快照（Doc 12.4.2）。生产环境由服务端签名，客户端只缓存
/// 签名快照；MVP 的本地模拟服务产生同样形状的对象，Signature 字段标记为
/// "dev-mock"，UI 会显式提示"本地模拟"。
/// </summary>
public sealed class PolicySnapshot
{
    /// <summary>服务端策略版本号，单调递增。</summary>
    public long PolicyVersion { get; set; } = 1;

    /// <summary>租户 ID。</summary>
    public string TenantId { get; set; } = "";

    /// <summary>设备 ID。</summary>
    public string DeviceId { get; set; } = "";

    /// <summary>默认应用 ID 列表（对应 DefaultAppView.Id）。</summary>
    public List<string> DefaultAllowIds { get; set; } = new();

    /// <summary>被服务端禁用的应用指纹（SHA-256）。</summary>
    public List<string> DeniedSha256 { get; set; } = new();

    /// <summary>策略签发时间（UTC）。</summary>
    public DateTimeOffset IssuedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>策略过期时间（UTC）。</summary>
    public DateTimeOffset ExpiresUtc { get; set; } = DateTimeOffset.UtcNow.AddHours(24);

    /// <summary>离线可用 TTL（小时）。</summary>
    public int OfflineTtlHours { get; set; } = 24;

    /// <summary>签名（十六进制）。MVP 为 "dev-mock:..."，真实环境为 ES256/Ed25519。</summary>
    public string ServerSignature { get; set; } = "";

    /// <summary>策略来源说明，UI 显示用。</summary>
    public string Issuer { get; set; } = "本地模拟服务";

    /// <summary>签名是否被验证（真实服务端接入后由 Agent 的验签器设置）。</summary>
    public bool SignatureVerified { get; set; }

    /// <summary>是否在有效期内。</summary>
    public bool IsFresh => DateTimeOffset.UtcNow < ExpiresUtc;
}
