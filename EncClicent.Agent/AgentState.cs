using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>
/// Agent 的持久状态（agent.state.json）。Contracts 只定义跨进程模型，
/// 这里把“Agent 自己需要记住的东西”聚成一个内部类型：当前会话、申请列表、
/// 已生效应用、本地拒绝指纹、服务端策略快照。
///
/// 为什么拒绝指纹要持久化：Doc 12.5.3 的缓存语义是“已有 deny → 直接拒绝”，
/// 如果只放内存，Agent 重启后同一个恶意样本会被重新走一遍上传/审批。
/// </summary>
internal sealed class AgentState
{
    /// <summary>当前本地会话；未登录为 null。</summary>
    public LoginSession? Session { get; set; }

    /// <summary>申请与审批记录（按创建时间倒序由读方排序）。</summary>
    public List<ApprovalRequest> Approvals { get; set; } = new();

    /// <summary>已生效（已允许）的应用。</summary>
    public List<ManagedApp> ManagedApps { get; set; } = new();

    /// <summary>被拒绝应用的 SHA-256（小写十六进制），命中即自动拒绝。</summary>
    public List<string> DeniedSha256 { get; set; } = new();

    /// <summary>最近一次由本地模拟服务签发的策略快照（持久化版本号，跨重启递增）。</summary>
    public PolicySnapshot? ServerPolicy { get; set; }
}
