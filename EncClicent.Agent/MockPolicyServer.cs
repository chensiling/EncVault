using System.Security.Cryptography;
using System.Text;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>
/// 本地模拟服务端（Doc 12.4.2 的 MVP 形态）。真实服务端会签名策略快照并由客户端
/// 验签；这里产生“形状完全一致”的快照，签名值标记为 <c>dev-mock:</c>，
/// <see cref="PolicySnapshot.SignatureVerified"/> 只在开发模式为 true。
///
/// 版本号持久化在 agent.state.json 里，跨重启单调递增：这样 UI 能观察到
/// “策略版本前进”，也模拟了服务端 revocation 的机制（旧版本作废）。
/// </summary>
internal sealed class MockPolicyServer
{
    private readonly AgentLog _log;

    public MockPolicyServer(AgentLog log)
    {
        _log = log;
    }

    /// <summary>
    /// 保证 state 里有一份可用快照：缺失、过期、租户/设备不匹配或 force 时重新签发。
    /// 返回 true 表示 state 被修改（调用方需要保存）。
    /// </summary>
    public bool EnsureSnapshot(
        AgentConfig config,
        AgentState state,
        IReadOnlyList<string> defaultAllowIds,
        bool force)
    {
        if (config.ServerMode != ServerMode.Mock)
        {
            // 远程模式没有本地模拟快照，也绝不伪造一个“已验签”的远程策略。
            if (state.ServerPolicy is not null)
            {
                state.ServerPolicy = null;
                return true;
            }

            return false;
        }

        var existing = state.ServerPolicy;

        var needsNew = force ||
                       existing is null ||
                       !existing.IsFresh ||
                       !string.Equals(existing.TenantId, config.TenantId, StringComparison.Ordinal) ||
                       !string.Equals(existing.DeviceId, config.DeviceId, StringComparison.Ordinal);

        if (!needsNew)
        {
            return false;
        }

        state.ServerPolicy = Issue(config, state, defaultAllowIds);
        _log.Info($"本地模拟服务已签发策略快照：版本 {state.ServerPolicy.PolicyVersion}，有效期至 {state.ServerPolicy.ExpiresUtc:O}");
        return true;
    }

    /// <summary>立即签发一份新版本快照（不写状态文件，调用方负责保存）。</summary>
    public PolicySnapshot Issue(AgentConfig config, AgentState state, IReadOnlyList<string> defaultAllowIds)
    {
        var issued = DateTimeOffset.UtcNow;
        var ttl = config.OfflineTtlHours is > 0 and <= 720 ? config.OfflineTtlHours : 24;

        var snapshot = new PolicySnapshot
        {
            PolicyVersion = (state.ServerPolicy?.PolicyVersion ?? 0) + 1,
            TenantId = config.TenantId,
            DeviceId = config.DeviceId,
            DefaultAllowIds = defaultAllowIds.ToList(),
            DeniedSha256 = state.DeniedSha256.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            IssuedUtc = issued,
            ExpiresUtc = issued.AddHours(ttl),
            OfflineTtlHours = ttl,
            Issuer = "本地模拟服务（EncVault Mock，尚未接入远程服务端）",
            // 开发模式视作“本地模拟验签通过”；关掉开发模式后，没有真实服务端签名，
            // 这里必须保持 false，不能假装验签成功。
            SignatureVerified = config.DevMode,
        };

        snapshot.ServerSignature = "dev-mock:" + ComputeMockSignature(snapshot);
        return snapshot;
    }

    /// <summary>模拟签名：对规范化字段做 SHA-256。真实实现是服务端 HSM 的 ES256/Ed25519 签名。</summary>
    private static string ComputeMockSignature(PolicySnapshot snapshot)
    {
        var builder = new StringBuilder(256);
        builder.Append(snapshot.PolicyVersion).Append('|');
        builder.Append(snapshot.TenantId).Append('|');
        builder.Append(snapshot.DeviceId).Append('|');
        builder.Append(string.Join(',', snapshot.DefaultAllowIds)).Append('|');
        builder.Append(string.Join(',', snapshot.DeniedSha256)).Append('|');
        builder.Append(snapshot.IssuedUtc.ToUniversalTime().ToString("O")).Append('|');
        builder.Append(snapshot.ExpiresUtc.ToUniversalTime().ToString("O"));

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(builder.ToString()))).ToLowerInvariant();
    }
}
