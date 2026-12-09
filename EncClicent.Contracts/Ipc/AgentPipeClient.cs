using System.IO.Pipes;
using System.Text.Json;
using EncClicent.Contracts.Json;

namespace EncClicent.Contracts.Ipc;

/// <summary>
/// UI 侧的 Agent 客户端：连接命名管道、发送命令、解析回复、断线重连一次。
/// 所有请求串行化（一个管道句柄上一次只有一个未完成请求），调用方可以
/// 从多个页面并发调用，这里统一排队。
/// </summary>
public sealed class AgentPipeClient : IAsyncDisposable
{
    private const int ConnectTimeoutSeconds = 5;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly string _pipeName;
    private NamedPipeClientStream? _pipe;
    private int _nextRequestId;
    private bool _disposed;

    public AgentPipeClient(string? pipeName = null)
    {
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? ProductInfo.DefaultPipeName : pipeName;
    }

    /// <summary>管道名。</summary>
    public string PipeName => _pipeName;

    /// <summary>
    /// 单次请求的超时。Agent 的每个命令都应在毫秒级返回（审批流水线在后台推进，
    /// 不阻塞请求），所以 60 秒足够宽松；超时宁可报错，也不能让 UI 线程无限等。
    /// </summary>
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>当前是否连上（不代表 Agent 一定还活着，只是句柄状态）。</summary>
    public bool IsConnected => _pipe?.IsConnected == true;

    /// <summary>建立连接（幂等）。</summary>
    public async Task ConnectAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            await ConnectLockedAsync(timeout, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>主动断开，下一次调用会重连。</summary>
    public void Disconnect()
    {
        var pipe = _pipe;
        _pipe = null;
        pipe?.Dispose();
    }

    private async Task ConnectLockedAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_pipe?.IsConnected == true)
        {
            return;
        }

        _pipe?.Dispose();
        _pipe = null;

        var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);

        try
        {
            using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(timeout);
            await pipe.ConnectAsync(timeoutSource.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            pipe.Dispose();
            throw new AgentException("连接 EncVault Agent 超时（Agent 未运行？）", "agent_unavailable");
        }
        catch (IOException exception)
        {
            pipe.Dispose();
            throw new AgentException("连接 EncVault Agent 失败：" + exception.Message, "agent_unavailable", exception);
        }

        _pipe = pipe;
    }

    /// <summary>发送命令并返回原始回复（失败状态不抛异常，由调用方决定）。</summary>
    public async Task<AgentReply> SendAsync(AgentCommand command, object? payload, CancellationToken cancellationToken)
    {
        var requestId = Interlocked.Increment(ref _nextRequestId).ToString();
        var envelope = new AgentEnvelope
        {
            ProtocolVersion = ProductInfo.PipeProtocolVersion,
            RequestId = requestId,
            Command = command,
            Payload = payload is null
                ? null
                : JsonSerializer.SerializeToElement(payload, payload.GetType(), EncJson.Compact),
        };

        var requestBytes = JsonSerializer.SerializeToUtf8Bytes(envelope, EncJson.Compact);
        var lastException = (Exception?)null;

        for (var attempt = 0; attempt < 2; attempt++)
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

            try
            {
                // 连接 + 一次完整往返共享同一个超时：Agent 卡死时 UI 不能跟着卡死。
                using var operationSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                operationSource.CancelAfter(RequestTimeout);
                var operationToken = operationSource.Token;

                if (_pipe?.IsConnected != true)
                {
                    await ConnectLockedAsync(TimeSpan.FromSeconds(ConnectTimeoutSeconds), operationToken).ConfigureAwait(false);
                }

                await PipeFraming.WriteFrameAsync(_pipe!, requestBytes, operationToken).ConfigureAwait(false);
                var replyBytes = await PipeFraming.ReadFrameAsync(_pipe!, ProductInfo.MaxPipeFrameBytes, operationToken).ConfigureAwait(false);

                if (replyBytes is null)
                {
                    throw new AgentException("Agent 关闭了管道", "agent_unavailable");
                }

                var reply = JsonSerializer.Deserialize<AgentReply>(replyBytes, EncJson.Compact)
                            ?? throw new AgentException("Agent 回复无法解析", "protocol_error");

                if (!string.Equals(reply.RequestId, requestId, StringComparison.Ordinal))
                {
                    throw new AgentException("Agent 回复与请求不匹配", "protocol_error");
                }

                if (reply.ProtocolVersion != ProductInfo.PipeProtocolVersion)
                {
                    throw new AgentException(
                        $"Agent 管道协议版本 {reply.ProtocolVersion} 与本客户端 {ProductInfo.PipeProtocolVersion} 不匹配，请重新构建客户端与 Agent。",
                        "protocol_mismatch");
                }

                return reply;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                lastException = new AgentException($"EncVault Agent 响应超时（{RequestTimeout.TotalSeconds:0} 秒）", "agent_timeout");
                Disconnect();
                break;
            }
            catch (Exception exception) when (attempt == 0 && IsRecoverableTransportError(exception, cancellationToken))
            {
                // 管道可能刚好在 Agent 重启时断掉：丢掉旧句柄，重连一次再试。
                lastException = exception;
                Disconnect();
            }
            finally
            {
                _gate.Release();
            }
        }

        throw new AgentException(
            "与 EncVault Agent 的通信失败：" + (lastException?.Message ?? "未知错误"),
            "agent_unavailable",
            lastException);
    }

    /// <summary>发送命令并把回复载荷反序列化为 <typeparamref name="TReply"/>；失败抛 <see cref="AgentException"/>。</summary>
    public async Task<TReply> SendAsync<TReply>(AgentCommand command, object? payload, CancellationToken cancellationToken)
    {
        var reply = await SendAsync(command, payload, cancellationToken).ConfigureAwait(false);

        if (!reply.Success)
        {
            throw new AgentException(reply.Error ?? "EncVault Agent 返回失败", reply.ErrorCode);
        }

        if (reply.Payload is null)
        {
            throw new AgentException("EncVault Agent 回复缺少数据", "protocol_error");
        }

        return reply.Payload.Value.Deserialize<TReply>(EncJson.Compact)
               ?? throw new AgentException("EncVault Agent 回复数据为空", "protocol_error");
    }

    /// <summary>发送没有返回载荷的命令（成功即可）。</summary>
    public async Task SendVoidAsync(AgentCommand command, object? payload, CancellationToken cancellationToken)
    {
        var reply = await SendAsync(command, payload, cancellationToken).ConfigureAwait(false);

        if (!reply.Success)
        {
            throw new AgentException(reply.Error ?? "EncVault Agent 返回失败", reply.ErrorCode);
        }
    }

    /// <summary>便捷 Ping。</summary>
    public Task<PingReply> PingAsync(CancellationToken cancellationToken) =>
        SendAsync<PingReply>(AgentCommand.Ping, new PingRequest { ClientVersion = ProductInfo.Version }, cancellationToken);

    /// <summary>便捷快照。</summary>
    public Task<SnapshotReply> GetSnapshotAsync(CancellationToken cancellationToken) =>
        SendAsync<SnapshotReply>(AgentCommand.GetSnapshot, null, cancellationToken);

    private static bool IsRecoverableTransportError(Exception exception, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        return exception is IOException or EndOfStreamException or ObjectDisposedException;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Disconnect();
        await Task.Yield();
        _gate.Dispose();
    }
}
