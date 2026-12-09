using EncClicent.Contracts;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;

namespace EncClicent.Services;

/// <summary>
/// 真实 Agent 客户端：把 <see cref="IAgentClient"/> 的每个方法映射到
/// Contracts 里定义的管道命令。UI 不额外解释协议，也不做本地探测。
/// </summary>
public sealed class PipeAgentClient : IAgentClient
{
    private readonly AgentPipeClient _client;

    public PipeAgentClient(string? pipeName = null)
    {
        _client = new AgentPipeClient(pipeName);
    }

    /// <inheritdoc />
    public string DisplayName => $"命名管道 {_client.PipeName}";

    /// <inheritdoc />
    public bool IsDemo => false;

    /// <summary>底层管道客户端（登录窗口做快速连接探测用）。</summary>
    public AgentPipeClient Inner => _client;

    /// <inheritdoc />
    public Task<PingReply> PingAsync(CancellationToken cancellationToken) => _client.PingAsync(cancellationToken);

    /// <inheritdoc />
    public async Task<LoginSession> LoginAsync(LoginRequest request, CancellationToken cancellationToken)
    {
        var reply = await _client.SendAsync<LoginReply>(AgentCommand.Login, request, cancellationToken)
            .ConfigureAwait(true);
        return reply.Session;
    }

    /// <inheritdoc />
    public async Task LogoutAsync(string? userName, CancellationToken cancellationToken)
    {
        await _client.SendVoidAsync(AgentCommand.Logout, new LogoutRequest { UserName = userName }, cancellationToken)
            .ConfigureAwait(true);
    }

    /// <inheritdoc />
    public async Task<DashboardSnapshot> GetSnapshotAsync(CancellationToken cancellationToken)
    {
        var reply = await _client.SendAsync<SnapshotReply>(AgentCommand.GetSnapshot, null, cancellationToken)
            .ConfigureAwait(true);
        return reply.Snapshot;
    }

    /// <inheritdoc />
    public async Task<AuditQueryResult> QueryAuditAsync(AuditQuery query, CancellationToken cancellationToken)
    {
        var reply = await _client.SendAsync<AuditQueryReply>(AgentCommand.QueryAudit, query, cancellationToken)
            .ConfigureAwait(true);
        return reply.Result;
    }

    /// <inheritdoc />
    public Task<CreateApprovalReply> CreateApprovalAsync(CreateApprovalPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<CreateApprovalReply>(AgentCommand.CreateApproval, payload, cancellationToken);

    /// <inheritdoc />
    public Task<DecideApprovalReply> DecideApprovalAsync(DecideApprovalPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<DecideApprovalReply>(AgentCommand.DecideApproval, payload, cancellationToken);

    /// <inheritdoc />
    public Task<CancelApprovalReply> CancelApprovalAsync(CancelApprovalPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<CancelApprovalReply>(AgentCommand.CancelApproval, payload, cancellationToken);

    /// <inheritdoc />
    public Task<AddManagedAppReply> AddManagedAppAsync(AddManagedAppPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<AddManagedAppReply>(AgentCommand.AddManagedApp, payload, cancellationToken);

    /// <inheritdoc />
    public Task<RemoveManagedAppReply> RemoveManagedAppAsync(RemoveManagedAppPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<RemoveManagedAppReply>(AgentCommand.RemoveManagedApp, payload, cancellationToken);

    /// <inheritdoc />
    public Task<SetBoxRootsReply> SetBoxRootsAsync(SetBoxRootsPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<SetBoxRootsReply>(AgentCommand.SetBoxRoots, payload, cancellationToken);

    /// <inheritdoc />

    /// <inheritdoc />
    public Task<SetPreferencesReply> SetPreferencesAsync(SetPreferencesPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<SetPreferencesReply>(AgentCommand.SetPreferences, payload, cancellationToken);

    /// <inheritdoc />
    public Task<RefreshPolicyReply> RefreshPolicyAsync(CancellationToken cancellationToken)
        => _client.SendAsync<RefreshPolicyReply>(AgentCommand.RefreshPolicy, null, cancellationToken);

    /// <inheritdoc />
    public Task<ProtectionActionReply> ActivateProtectionAsync(ProtectionActionRequest request, CancellationToken cancellationToken)
        => _client.SendAsync<ProtectionActionReply>(AgentCommand.ActivateProtection, request, cancellationToken);

    /// <inheritdoc />
    public Task<ProtectionActionReply> DeactivateProtectionAsync(ProtectionActionRequest request, CancellationToken cancellationToken)
        => _client.SendAsync<ProtectionActionReply>(AgentCommand.DeactivateProtection, request, cancellationToken);

    /// <inheritdoc />
    public Task<TestSessionReply> BeginTestSessionAsync(TestSessionRequest request, CancellationToken cancellationToken)
        => _client.SendAsync<TestSessionReply>(AgentCommand.BeginTestSession, request, cancellationToken);

    /// <inheritdoc />
    public Task<TestSessionReply> EndTestSessionAsync(TestSessionRequest request, CancellationToken cancellationToken)
        => _client.SendAsync<TestSessionReply>(AgentCommand.EndTestSession, request, cancellationToken);

    /// <inheritdoc />
    public Task<CreateDecryptRequestReply> CreateDecryptRequestAsync(CreateDecryptRequestPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<CreateDecryptRequestReply>(AgentCommand.CreateDecryptRequest, payload, cancellationToken);

    /// <inheritdoc />
    public Task<ExecuteDecryptExportReply> ExecuteDecryptExportAsync(ExecuteDecryptExportPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<ExecuteDecryptExportReply>(AgentCommand.ExecuteDecryptExport, payload, cancellationToken);
    /// <inheritdoc />
    public Task<GetServerDecryptRequestReply> GetServerDecryptRequestAsync(GetServerDecryptRequestPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<GetServerDecryptRequestReply>(AgentCommand.GetServerDecryptRequest, payload, cancellationToken);

    /// <inheritdoc />
    public Task<SubmitWhitelistRequestReply> SubmitWhitelistRequestAsync(SubmitWhitelistRequestPayload payload, CancellationToken cancellationToken)
        => _client.SendAsync<SubmitWhitelistRequestReply>(AgentCommand.SubmitWhitelistRequest, payload, cancellationToken);


    /// <inheritdoc />
    public async Task<IReadOnlyList<WhitelistRequestView>> GetWhitelistRequestsAsync(CancellationToken cancellationToken)
    {
        var reply = await _client.SendAsync<WhitelistRequestListReply>(
            AgentCommand.GetWhitelistRequests, null, cancellationToken).ConfigureAwait(true);

        return reply.Requests;
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync() => _client.DisposeAsync();
}
