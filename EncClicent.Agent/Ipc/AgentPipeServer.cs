using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text.Json;
using EncClicent.Agent.Native;
using EncClicent.Contracts;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Json;

namespace EncClicent.Agent.Ipc;

/// <summary>
/// 命名管道服务端（Doc 12.3：UI 不提权，通过管道访问 Agent）。每个连接一条
/// 管道实例，读到帧后交给 <c>processFrame</c> 处理；并发连接靠“接受一个连接
/// 立刻创建下一个等待实例”实现，而不是串行处理客户端。
///
/// 安全：
///  * ACL 来自 Contracts.<see cref="AgentPipeSecurity"/>（已认证用户读写 + SYSTEM/Administrators 完全控制），
///    不放开 Everyone；
///  * 每连接解析调用者进程与令牌，交给业务层做权限判断（UI 自称的角色不算数）。
/// </summary>
internal sealed class AgentPipeServer : IAsyncDisposable
{
    private const int MaxServerInstances = 8;

    private readonly string _pipeName;
    private readonly Func<byte[], PipeClientIdentity, CancellationToken, Task<AgentReply>> _processFrame;
    private readonly AgentLog _log;
    private readonly Action<PipeClientIdentity>? _onClientConnected;
    private readonly Action<int>? _onClientCountChanged;
    private readonly CancellationTokenSource _cancellation = new();
    private readonly ConcurrentDictionary<NamedPipeServerStream, byte> _connections = new();
    private int _activeConnections;
    private Task? _acceptLoop;
    private bool _disposed;

    public AgentPipeServer(
        string pipeName,
        Func<byte[], PipeClientIdentity, CancellationToken, Task<AgentReply>> processFrame,
        AgentLog log,
        Action<PipeClientIdentity>? onClientConnected = null,
        Action<int>? onClientCountChanged = null)
    {
        _pipeName = pipeName;
        _processFrame = processFrame;
        _log = log;
        _onClientConnected = onClientConnected;
        _onClientCountChanged = onClientCountChanged;
    }

    /// <summary>管道名。</summary>
    public string PipeName => _pipeName;

    /// <summary>启动接受循环（不阻塞）。</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _acceptLoop ??= Task.Run(AcceptLoopAsync);
    }

    private async Task AcceptLoopAsync()
    {
        _log.Info($"命名管道开始监听：\\\\.\\pipe\\{_pipeName}");

        while (!_cancellation.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;

            try
            {
                pipe = CreatePipeInstance();
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // 管道名被占用/权限问题：短暂退避，别把 CPU 打满。
                _log.Error($"创建命名管道实例失败：{_pipeName}", exception);
                await Task.Delay(500, _cancellation.Token).ConfigureAwait(false);
                continue;
            }

            try
            {
                await pipe.WaitForConnectionAsync(_cancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                continue;
            }

            _connections[pipe] = 0;
            _ = HandleConnectionAsync(pipe);
        }
    }

    private NamedPipeServerStream CreatePipeInstance()
    {
        var security = AgentPipeSecurity.Create();

        // Contracts 的 ACL 只给“已认证用户”读写、给 SYSTEM/Administrators 完全控制。
        // Windows 要求想创建同名的“下一个管道实例”必须对已有管道持有
        // FILE_CREATE_PIPE_INSTANCE——普通用户没有这个权限，而 Agent 若以
        // 非管理员/非 SYSTEM 的控制台模式运行（开发联调、--selftest），
        // 就会在第一个连接之后无法再创建实例。这里只给“Agent 自己的运行账户”
        // 补完全控制（不放开给其他用户，否则别的账户可以抢注实例劫持 UI 连接）。
        try
        {
            using var currentIdentity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var currentUser = currentIdentity.User;

            if (currentUser is not null)
            {
                security.AddAccessRule(new System.IO.Pipes.PipeAccessRule(
                    currentUser,
                    System.IO.Pipes.PipeAccessRights.FullControl,
                    System.Security.AccessControl.AccessControlType.Allow));
            }
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or System.Security.Principal.IdentityNotMappedException or PlatformNotSupportedException)
        {
            // 拿不到当前账户 SID 时保持 Contracts 的原始 ACL；服务形态（SYSTEM）本来就有完全控制。
        }

        return NamedPipeServerStreamAcl.Create(
            _pipeName,
            PipeDirection.InOut,
            MaxServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.WriteThrough,
            inBufferSize: 64 * 1024,
            outBufferSize: 64 * 1024,
            pipeSecurity: security);
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream pipe)
    {
        var identity = PipeClientIdentity.FromPipe(pipe);
        _log.Info($"UI 已连接：{identity.Describe()}（管道 {_pipeName}）");

        // 连接数回调先于"连接审计"：AgentRuntime 用它取消/启动自动锁盒计时，
        // 计时状态必须尽早准确（审计只是留痕，晚一步不影响语义）。
        var activeConnections = Interlocked.Increment(ref _activeConnections);
        NotifyClientCountChanged(activeConnections);

        try
        {
            _onClientConnected?.Invoke(identity);
        }
        catch (Exception exception)
        {
            _log.Warn("记录连接审计失败：" + exception.Message);
        }

        try
        {
            while (!_cancellation.IsCancellationRequested && pipe.IsConnected)
            {
                byte[]? frame;

                try
                {
                    frame = await PipeFraming
                        .ReadFrameAsync(pipe, ProductInfo.MaxPipeFrameBytes, _cancellation.Token)
                        .ConfigureAwait(false);
                }
                catch (AgentException exception)
                {
                    // 帧被破坏：尽力回一个结构化错误，然后断开这条连接（继续读会错位）。
                    _log.Warn($"管道帧非法（{identity.Describe()}）：{exception.Message}");
                    await TryWriteReplyAsync(pipe, AgentRequestProcessor.Fail("", exception.Message, "protocol_error"))
                        .ConfigureAwait(false);
                    break;
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception exception) when (exception is IOException or ObjectDisposedException)
                {
                    // 客户端断开属于正常事件。
                    break;
                }

                if (frame is null)
                {
                    break;
                }

                AgentReply reply;

                try
                {
                    reply = await _processFrame(frame, identity, _cancellation.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception exception)
                {
                    // 处理器本身不应抛异常（它内部会转成 AgentReply），兜底也要回结构化错误。
                    _log.Error("处理管道请求时出现未捕获异常", exception);
                    reply = AgentRequestProcessor.Fail("", "Agent 内部错误：" + exception.Message, "agent_error");
                }

                if (!await TryWriteReplyAsync(pipe, reply).ConfigureAwait(false))
                {
                    break;
                }
            }
        }
        finally
        {
            _connections.TryRemove(pipe, out _);
            await pipe.DisposeAsync().ConfigureAwait(false);
            _log.Info($"UI 连接已断开：{identity.Describe()}");
            NotifyClientCountChanged(Interlocked.Decrement(ref _activeConnections));
        }
    }

    /// <summary>
    /// 连接数变化的单点出口。回调抛异常不能把连接处理线程带崩（否则 UI 会断连），
    /// 也不能让自动锁盒逻辑静默失效——记日志后继续。
    /// </summary>
    private void NotifyClientCountChanged(int activeConnections)
    {
        if (_onClientCountChanged is null)
        {
            return;
        }

        try
        {
            _onClientCountChanged(activeConnections);
        }
        catch (Exception exception)
        {
            _log.Error($"处理客户端连接数变化（{activeConnections}）失败", exception);
        }
    }

    private async Task<bool> TryWriteReplyAsync(NamedPipeServerStream pipe, AgentReply reply)
    {
        try
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(reply, EncJson.Compact);
            await PipeFraming.WriteFrameAsync(pipe, bytes, _cancellation.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException)
        {
            return false;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        try
        {
            _cancellation.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        foreach (var connection in _connections.Keys)
        {
            try
            {
                connection.Dispose();
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
            }
        }

        if (_acceptLoop is not null)
        {
            try
            {
                await _acceptLoop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception exception)
            {
                _log.Warn("管道接受循环退出时异常：" + exception.Message);
            }
        }

        _cancellation.Dispose();
        _log.Info($"命名管道已停止：{_pipeName}");
    }
}
