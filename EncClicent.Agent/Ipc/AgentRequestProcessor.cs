using System.Text.Json;
using EncClicent.Agent.Native;
using EncClicent.Contracts;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Json;

namespace EncClicent.Agent.Ipc;

/// <summary>
/// 管道请求的“第一道门”：把原始帧解析成 <see cref="AgentEnvelope"/>，处理
/// 协议版本与未知命令，再交给命令分发器。
///
/// 为什么先 JsonDocument 再反序列化：<c>command</c> 未知时反序列化会抛
/// JsonException，但 UI 需要拿到带 RequestId 的结构化错误回复而不是断连。
/// 先手工取出 requestId/protocolVersion，才能把错误对回请求。
/// </summary>
internal sealed class AgentRequestProcessor
{
    private readonly AgentCommandDispatcher _dispatcher;
    private readonly AgentLog _log;

    public AgentRequestProcessor(AgentCommandDispatcher dispatcher, AgentLog log)
    {
        _dispatcher = dispatcher;
        _log = log;
    }

    /// <summary>处理一帧请求，永远返回 <see cref="AgentReply"/>（不抛协议级异常）。</summary>
    public async Task<AgentReply> ProcessAsync(byte[] frame, PipeClientIdentity caller, CancellationToken cancellationToken)
    {
        var requestId = "";
        var protocolVersion = ProductInfo.PipeProtocolVersion;
        AgentEnvelope? envelope = null;
        string? parseError = null;

        try
        {
            using var document = JsonDocument.Parse(frame);
            var root = document.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                parseError = "请求必须是一个 JSON 对象";
            }
            else
            {
                if (root.TryGetProperty("requestId", out var requestIdElement) &&
                    requestIdElement.ValueKind == JsonValueKind.String)
                {
                    requestId = requestIdElement.GetString() ?? "";
                }

                if (root.TryGetProperty("protocolVersion", out var versionElement) &&
                    versionElement.ValueKind == JsonValueKind.Number)
                {
                    protocolVersion = versionElement.GetInt32();
                }

                envelope = JsonSerializer.Deserialize<AgentEnvelope>(frame, EncJson.Compact);

                if (envelope is null)
                {
                    parseError = "请求为空";
                }
            }
        }
        catch (JsonException exception)
        {
            parseError = "未知命令或请求不是合法的 AgentEnvelope JSON：" + exception.Message;
        }
        catch (InvalidOperationException exception)
        {
            parseError = "请求字段类型错误：" + exception.Message;
        }

        if (parseError is not null)
        {
            _log.Warn($"[IPC] 请求解析失败（{caller.Describe()}）：{parseError}");
            return Fail(requestId, parseError, "protocol_error");
        }

        if (protocolVersion != ProductInfo.PipeProtocolVersion ||
            envelope!.ProtocolVersion != ProductInfo.PipeProtocolVersion)
        {
            var message =
                $"管道协议版本不匹配：请求 v{protocolVersion}，Agent v{ProductInfo.PipeProtocolVersion}。" +
                "请使用与本 Agent 同一版本的客户端重新连接。";
            _log.Warn($"[IPC] {message}");
            return Fail(requestId, message, "protocol_mismatch");
        }

        _log.Info($"[IPC] {envelope.Command} ← {caller.Describe()}");
        return await _dispatcher.DispatchAsync(envelope, caller, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>构造失败回复（管道层与命令层共用）。</summary>
    public static AgentReply Fail(string requestId, string message, string code) => new()
    {
        ProtocolVersion = ProductInfo.PipeProtocolVersion,
        RequestId = requestId,
        Success = false,
        Error = message,
        ErrorCode = code,
    };

    /// <summary>构造成功回复（无载荷）。</summary>
    public static AgentReply Ok(string requestId, object? payload = null) => new()
    {
        ProtocolVersion = ProductInfo.PipeProtocolVersion,
        RequestId = requestId,
        Success = true,
        Payload = payload is null
            ? null
            : JsonSerializer.SerializeToElement(payload, payload.GetType(), EncJson.Compact),
    };
}
