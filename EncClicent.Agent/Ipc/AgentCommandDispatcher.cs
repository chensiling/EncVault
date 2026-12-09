using System.Text.Json;
using EncClicent.Agent.Native;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Json;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent.Ipc;

/// <summary>
/// 把 <see cref="AgentCommand"/> 映射到 <see cref="AgentRuntime"/> 的业务方法。
/// 所有命令共用一套错误约定：
///  * <see cref="AgentException"/> → Success=false + 中文 Error + 机器可读 ErrorCode；
///  * 参数 JSON 反序列化失败 → invalid_argument；
///  * 其他异常 → agent_error（并写 ERROR 日志）。
/// 新增命令时只需在这里加一个 case（协议里是字符串枚举，老 UI 遇未知命令会拿到
/// protocol_error 而不是断连）。
/// </summary>
internal sealed class AgentCommandDispatcher
{
    private readonly AgentRuntime _runtime;

    public AgentCommandDispatcher(AgentRuntime runtime)
    {
        _runtime = runtime;
    }

    public async Task<AgentReply> DispatchAsync(
        AgentEnvelope envelope,
        PipeClientIdentity caller,
        CancellationToken cancellationToken)
    {
        var requestId = envelope.RequestId ?? "";

        try
        {
            switch (envelope.Command)
            {
                case AgentCommand.Ping:
                    return AgentRequestProcessor.Ok(requestId, _runtime.Ping(GetPayload<PingRequest>(envelope)));

                case AgentCommand.Login:
                    return AgentRequestProcessor.Ok(requestId, _runtime.Login(caller, GetPayload<LoginRequest>(envelope)));

                case AgentCommand.Logout:
                    return AgentRequestProcessor.Ok(requestId, _runtime.Logout(GetPayload<LogoutRequest>(envelope), caller));

                case AgentCommand.GetSnapshot:
                    return AgentRequestProcessor.Ok(requestId, _runtime.GetSnapshot(caller));

                case AgentCommand.QueryAudit:
                    return AgentRequestProcessor.Ok(requestId, _runtime.QueryAudit(GetPayload<AuditQuery>(envelope)));

                case AgentCommand.CreateApproval:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        await _runtime.CreateApprovalAsync(caller, GetPayload<CreateApprovalPayload>(envelope), cancellationToken)
                            .ConfigureAwait(false));

                case AgentCommand.DecideApproval:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        await _runtime.DecideApprovalAsync(caller, GetPayload<DecideApprovalPayload>(envelope), cancellationToken)
                            .ConfigureAwait(false));

                case AgentCommand.CancelApproval:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        await _runtime.CancelApprovalAsync(caller, GetPayload<CancelApprovalPayload>(envelope), cancellationToken)
                            .ConfigureAwait(false));

                case AgentCommand.AddManagedApp:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.AddManagedApp(caller, GetPayload<AddManagedAppPayload>(envelope)));

                case AgentCommand.RemoveManagedApp:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.RemoveManagedApp(caller, GetPayload<RemoveManagedAppPayload>(envelope)));

                case AgentCommand.SetBoxRoots:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.SetBoxRoots(caller, GetPayload<SetBoxRootsPayload>(envelope)));


                case AgentCommand.SetPreferences:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.SetPreferences(caller, GetPayload<SetPreferencesPayload>(envelope)));

                case AgentCommand.RefreshPolicy:
                    // RefreshPolicy 没有请求载荷（Contracts 里只有 Reply），直接触发渲染。
                    return AgentRequestProcessor.Ok(requestId, _runtime.RefreshPolicy(caller));

                case AgentCommand.ActivateProtection:
                    // Phase A：不要求管理员令牌（见 AgentRuntime.ActivateProtection 的注释）；
                    // 权限/驱动失败由业务层如实返回或抛出明确中文错误。
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.ActivateProtection(caller, GetPayload<ProtectionActionRequest>(envelope)));

                case AgentCommand.DeactivateProtection:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.DeactivateProtection(caller, GetPayload<ProtectionActionRequest>(envelope)));

                case AgentCommand.CreateDecryptRequest:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.CreateDecryptRequest(caller, GetPayload<CreateDecryptRequestPayload>(envelope)));

                case AgentCommand.ExecuteDecryptExport:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.ExecuteDecryptExport(caller, GetPayload<ExecuteDecryptExportPayload>(envelope)));

                case AgentCommand.SubmitWhitelistRequest:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.SubmitWhitelistRequest(caller, GetPayload<SubmitWhitelistRequestPayload>(envelope)));



                case AgentCommand.GetWhitelistRequests:
                    return AgentRequestProcessor.Ok(requestId, _runtime.GetWhitelistRequests(caller));
                case AgentCommand.GetServerSummary:
                    return AgentRequestProcessor.Ok(requestId, _runtime.GetServerSummary(caller));
                case AgentCommand.GetServerDecryptRequest:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.GetServerDecryptRequest(caller, GetPayload<GetServerDecryptRequestPayload>(envelope)));

                case AgentCommand.BeginTestSession:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.BeginTestSession(caller, GetPayload<TestSessionRequest>(envelope)));

                case AgentCommand.EndTestSession:
                    return AgentRequestProcessor.Ok(
                        requestId,
                        _runtime.EndTestSession(caller, GetPayload<TestSessionRequest>(envelope)));

                default:
                    return AgentRequestProcessor.Fail(
                        requestId,
                        $"Agent 不支持命令 {(int)envelope.Command}（可能客户端与 Agent 版本不一致）。",
                        "protocol_error");
            }
        }
        catch (AgentException exception)
        {
            _runtime.Log.Warn($"命令 {envelope.Command} 失败（{caller.Describe()}）：{exception.Message}（code={exception.Code ?? "agent_error"}）");
            return AgentRequestProcessor.Fail(requestId, exception.Message, exception.Code ?? "agent_error");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (JsonException exception)
        {
            _runtime.Log.Warn($"命令 {envelope.Command} 参数格式错误：{exception.Message}");
            return AgentRequestProcessor.Fail(requestId, "命令参数格式错误：" + exception.Message, "invalid_argument");
        }
        catch (Exception exception)
        {
            _runtime.Log.Error($"命令 {envelope.Command} 内部错误", exception);
            return AgentRequestProcessor.Fail(requestId, "Agent 内部错误：" + exception.Message, "agent_error");
        }
    }

    /// <summary>取强类型载荷；无载荷返回新实例（大多数命令都有默认值）。</summary>
    private static T GetPayload<T>(AgentEnvelope envelope)
        where T : new()
    {
        if (envelope.Payload is null || envelope.Payload.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return new T();
        }

        return envelope.Payload.Value.Deserialize<T>(EncJson.Compact) ?? new T();
    }
}
