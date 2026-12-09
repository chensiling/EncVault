using System.Diagnostics;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;

namespace EncClicent.Services;

/// <summary>保护生命周期阶段（界面文案与自检据此判断）。</summary>
public enum ProtectionLifecycleState
{
    /// <summary>还没有尝试过激活（登录前）。</summary>
    Idle,

    /// <summary>正在解锁盒子。</summary>
    Activating,

    /// <summary>盒子已解锁（驱动运行 + 密钥服务运行 + Armed）。</summary>
    Armed,

    /// <summary>正在锁定盒子。</summary>
    Locking,

    /// <summary>盒子已锁定（密钥服务停止，驱动保留加载）。</summary>
    Locked,

    /// <summary>激活/停用失败（原因见 <see cref="ProtectionLifecycle.LastFailure"/>，界面必须如实显示）。</summary>
    Failed,

    /// <summary>演示/截图模式：不调用真实 Agent，生命周期由演示数据模拟。</summary>
    Demo,
}

/// <summary>
/// 保护生命周期协调器：登录成功后调用 Agent 的 ActivateProtection（加载驱动 + 启动密钥服务），
/// 注销 / 关闭主窗口 / App 退出时调用 DeactivateProtection（停止密钥服务，盒子锁定）。
///
/// 设计要点：
/// <list type="bullet">
///   <item>幂等：同一次会话重复激活会被跳过；每个会话最多停用一次，App 退出兜底不会重复调用；</item>
///   <item>不阻塞退出：停用最多等待 2~3 秒，失败只写日志/提示，绝不卡住 UI；</item>
///   <item>不伪造成功：--demo / --screenshot 使用演示数据，绝不调用真实 Agent；
///         真实 Agent 不可用/激活失败时保留 Agent 返回的真实原因。</item>
/// </list>
/// </summary>
public sealed class ProtectionLifecycle
{
    /// <summary>登录时激活的保护操作超时（装驱动 + 起服务需要几秒，给足余量）。</summary>
    public static readonly TimeSpan ActivationTimeout = TimeSpan.FromSeconds(30);

    /// <summary>退出时停用的等待上限（要求 2~3 秒，超时直接放弃等待）。</summary>
    public static readonly TimeSpan DeactivationTimeout = TimeSpan.FromSeconds(2.5);

    private readonly object _sync = new();
    private readonly AppState _state;

    private int _session;
    private int _deactivatedSession;
    private bool _activationInProgress;
    private bool _deactivationInProgress;
    private TaskCompletionSource<bool>? _activationCompletion;
    private TaskCompletionSource<ProtectionActionReply?>? _deactivationCompletion;
    private bool _armed;
    private ProtectionLifecycleState _lifecycleState = ProtectionLifecycleState.Idle;
    private string _message = "";
    private string? _lastFailure;
    private ProtectionActionReply? _lastActivateReply;
    private ProtectionActionReply? _lastDeactivateReply;
    private DateTimeOffset? _lastActionUtc;
    private int _activateCalls;
    private int _deactivateCalls;

    public ProtectionLifecycle(AppState state)
    {
        _state = state;
    }
    /// <summary>生命周期状态/提示变化时触发；登录页据此启用/禁用登录按钮。</summary>
    public event EventHandler? StateChanged;

    private void NotifyStateChanged()
    {
        try
        {
            StateChanged?.Invoke(this, EventArgs.Empty);
        }
        catch
        {
            // 订阅者（UI）异常不能反向影响保护动作。
        }
    }

    // ---------------- 只读状态（界面绑定 / 自检断言） ----------------

    /// <summary>当前是否真实 Agent 模式（演示/截图模式跳过所有真实调用）。</summary>
    public bool IsRealAgent => !_state.IsDemo && !_state.Client.IsDemo;

    /// <summary>进程级运行模式说明。</summary>
    public string ModeText => IsRealAgent ? "真实 Agent" : _state.Options.IsScreenshotMode ? "截图模式" : "演示模式";

    /// <summary>盒子当前是否解锁（以最近一次 Agent 回复为准）。</summary>
    public bool Armed
    {
        get
        {
            lock (_sync)
            {
                return _armed;
            }
        }
    }

    /// <summary>当前阶段。</summary>
    public ProtectionLifecycleState State
    {
        get
        {
            lock (_sync)
            {
                return _lifecycleState;
            }
        }
    }

    /// <summary>最近一次激活/停用的可读说明（界面“盒子保护”卡直接显示）。</summary>
    public string Message
    {
        get
        {
            lock (_sync)
            {
                return _message;
            }
        }
    }

    /// <summary>最近一次失败原因；成功后清空。</summary>
    public string? LastFailure
    {
        get
        {
            lock (_sync)
            {
                return _lastFailure;
            }
        }
    }

    /// <summary>最近一次激活回复（含 Status / Policy，登录时可先于快照使用）。</summary>
    public ProtectionActionReply? LastActivateReply
    {
        get
        {
            lock (_sync)
            {
                return _lastActivateReply;
            }
        }
    }

    /// <summary>最近一次停用回复。</summary>
    public ProtectionActionReply? LastDeactivateReply
    {
        get
        {
            lock (_sync)
            {
                return _lastDeactivateReply;
            }
        }
    }

    /// <summary>最近一次动作时间（UTC）。</summary>
    public DateTimeOffset? LastActionUtc
    {
        get
        {
            lock (_sync)
            {
                return _lastActionUtc;
            }
        }
    }

    /// <summary>实际发起过多少次 ActivateProtection（自检断言“不重复激活”）。</summary>
    public int ActivateCallCount
    {
        get
        {
            lock (_sync)
            {
                return _activateCalls;
            }
        }
    }

    /// <summary>实际发起过多少次 DeactivateProtection（自检断言“不重复停用”）。</summary>
    public int DeactivateCallCount
    {
        get
        {
            lock (_sync)
            {
                return _deactivateCalls;
            }
        }
    }

    /// <summary>上一次停用是否成功（界面注销文案用）。</summary>
    public bool LastDeactivateSucceeded =>
        LastDeactivateReply is { Success: true } reply && !reply.Armed;

    // ---------------- 激活 ----------------

    /// <summary>
    /// 登录成功后解锁盒子。演示/截图模式直接跳过（不调用真实 Agent）；
    /// 已解锁时跳过重复调用；失败不抛异常，原因记录在 <see cref="LastFailure"/>。
    /// </summary>
    public async Task<ProtectionActionReply?> ActivateAsync(CancellationToken cancellationToken = default)
    {
        if (!IsRealAgent)
        {
            SkipInDemoMode("ActivateProtection");
            return null;
        }

        lock (_sync)
        {
            if (_activationInProgress)
            {
                _message = "保护激活已在进行中，已忽略重复请求。";
                ClientLog.WriteProtection("跳过重复激活：上一次激活尚未完成。");
                return _lastActivateReply;
            }

            if (_armed && _session > _deactivatedSession)
            {
                _message = "盒子已解锁，跳过重复激活。";
                ClientLog.WriteProtection("跳过重复激活：盒子已经处于解锁状态。");
                return _lastActivateReply;
            }

            _activationInProgress = true;
            _session++;
            _activationCompletion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _lifecycleState = ProtectionLifecycleState.Activating;
            _lastFailure = null;
            _message = "正在解锁盒子：加载驱动并启动密钥服务…";
        }

        var session = _session;
        var operation = ActivateCoreAsync(session, cancellationToken);

        try
        {
            return await operation.ConfigureAwait(true);
        }
        finally
        {
            TaskCompletionSource<bool>? completion;
            lock (_sync)
            {
                _activationInProgress = false;
                completion = _activationCompletion;
                _activationCompletion = null;
            }

            // 唤醒可能在 DeactivateAsync 里等激活收尾的退出路径。
            completion?.TrySetResult(true);
        }
    }

    private async Task<ProtectionActionReply?> ActivateCoreAsync(int session, CancellationToken cancellationToken)
    {
        ClientLog.WriteProtection($"第 {session} 次会话：调用 Agent ActivateProtection（加载驱动 + 启动密钥服务）…");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ActivationTimeout);

        try
        {
            lock (_sync)
            {
                _activateCalls++;
            }

            var reply = await _state.Client.ActivateProtectionAsync(
                new ProtectionActionRequest { OperatorName = _state.Session?.UserName },
                timeout.Token).ConfigureAwait(false);

            bool superseded;
            lock (_sync)
            {
                // 退出路径可能已经进入停用（_deactivatedSession 已推进）。这时激活回复
                // 不能把界面/状态重新改成“已解锁”——否则会出现密钥服务已停、UI 却显示
                // 解锁的假状态；以停用结果为准。
                superseded = session <= _deactivatedSession;
                if (!superseded)
                {
                    _armed = reply.Armed;
                    _lastActivateReply = reply;
                    _lastActionUtc = DateTimeOffset.UtcNow;
                    _message = string.IsNullOrWhiteSpace(reply.Message)
                        ? reply.Armed ? "盒子已解锁。" : "保护激活未完成。"
                        : reply.Message;
                    _lifecycleState = reply.Armed ? ProtectionLifecycleState.Armed : ProtectionLifecycleState.Failed;
                    _lastFailure = reply.Armed
                        ? null
                        : "解锁失败：" + (string.IsNullOrWhiteSpace(reply.Message) ? "Agent 未返回原因" : reply.Message);
                }
            }

            if (superseded)
            {
                ClientLog.WriteProtection(
                    $"激活结果已忽略：第 {session} 次会话已进入停用（{reply.Message}）；以停用结果为准。");
            }
            else if (reply.Armed)
            {
                ClientLog.WriteProtection($"激活成功：{reply.Message}");
            }
            else
            {
                ClientLog.WriteProtection($"激活失败（Agent 如实回复）：{reply.Message}");
            }

            NotifyStateChanged();
            return reply;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var failure = $"解锁超时：{ActivationTimeout.TotalSeconds:0} 秒内 Agent 未完成激活（驱动加载/服务启动可能卡住）。";
            RecordActivateFailure(failure, session);
            return null;
        }
        catch (OperationCanceledException)
        {
            var failure = "解锁被取消（客户端正在退出）。";
            RecordActivateFailure(failure, session);
            return null;
        }
        catch (Exception exception)
        {
            var failure = "解锁失败：" + exception.Message;
            RecordActivateFailure(failure, session);
            return null;
        }
    }

    private void RecordActivateFailure(string failure, int session)
    {
        bool superseded;
        lock (_sync)
        {
            superseded = session <= _deactivatedSession;
            if (!superseded)
            {
                _armed = false;
                _lifecycleState = ProtectionLifecycleState.Failed;
                _lastFailure = failure;
                _message = failure;
                _lastActionUtc = DateTimeOffset.UtcNow;
            }
        }

        ClientLog.WriteProtection(superseded
            ? $"激活失败结果已忽略：第 {session} 次会话已进入停用；{failure}"
            : failure);
        NotifyStateChanged();
    }

    // ---------------- 停用 ----------------

    /// <summary>
    /// 锁定盒子（停止密钥服务）。注销 / 关闭主窗口 / App 退出都会调用；每个会话最多一次。
    /// 失败不抛异常，原因记录在 <see cref="LastFailure"/>。
    /// </summary>
    public async Task<ProtectionActionReply?> DeactivateAsync(TimeSpan timeout)
    {
        if (!IsRealAgent)
        {
            SkipInDemoMode("DeactivateProtection");
            return null;
        }

        Task<ProtectionActionReply?>? pendingDeactivation = null;
        Task? pendingActivation = null;
        int session = 0;

        lock (_sync)
        {
            if (_deactivationInProgress)
            {
                // 退出路径（窗口 Closing + App.OnExit）可能并发进来：不要各发一次
                // DeactivateProtection，而是等正在进行的那个收尾再返回它的结果。
                pendingDeactivation = _deactivationCompletion?.Task;
                ClientLog.WriteProtection("停用已在进行中，等待上一次停用收尾。");
            }
            else if (_session == 0)
            {
                ClientLog.WriteProtection("跳过停用：本次进程没有发起过保护激活（例如登录前就退出）。");
                return null;
            }
            else if (_deactivatedSession >= _session)
            {
                ClientLog.WriteProtection($"跳过重复停用：第 {_session} 次会话已经停用过保护。");
                return _lastDeactivateReply;
            }
            else
            {
                // 先占位，保证并发/兜底路径不会重复调用 Agent。
                _deactivatedSession = _session;
                _deactivationInProgress = true;
                _deactivationCompletion = new TaskCompletionSource<ProtectionActionReply?>(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                _lifecycleState = ProtectionLifecycleState.Locking;
                session = _session;
                pendingActivation = _activationCompletion?.Task;
            }
        }

        if (pendingDeactivation is not null)
        {
            await Task.WhenAny(pendingDeactivation, Task.Delay(timeout)).ConfigureAwait(false);
            return _lastDeactivateReply;
        }

        try
        {
            // 如果激活还在进行，先等它收尾（最多等掉这次停用预算的一半）。
            if (pendingActivation is not null)
            {
                var wait = TimeSpan.FromMilliseconds(Math.Max(200, timeout.TotalMilliseconds / 2));
                await Task.WhenAny(pendingActivation, Task.Delay(wait)).ConfigureAwait(false);
            }

            var reply = await DeactivateCoreAsync(session, timeout).ConfigureAwait(false);

            lock (_sync)
            {
                _armed = reply is null ? _armed : reply.Armed;
                _lastDeactivateReply = reply;
                _lastActionUtc = DateTimeOffset.UtcNow;

                if (reply is null)
                {
                    // DeactivateCoreAsync 已经写好失败原因。
                }
                else if (reply.Success && !reply.Armed)
                {
                    _lifecycleState = ProtectionLifecycleState.Locked;
                    _lastFailure = null;
                    _message = string.IsNullOrWhiteSpace(reply.Message)
                        ? "盒子已锁定：密钥服务已停止，盒内加密文件不可访问（驱动保留加载）。"
                        : reply.Message;
                }
                else
                {
                    _lifecycleState = ProtectionLifecycleState.Failed;
                    _lastFailure = "锁定失败：" + (string.IsNullOrWhiteSpace(reply.Message) ? "Agent 未返回原因" : reply.Message);
                    _message = _lastFailure;
                }
            }

            NotifyStateChanged();
            return reply;
        }
        finally
        {
            TaskCompletionSource<ProtectionActionReply?>? completion;
            lock (_sync)
            {
                _deactivationInProgress = false;
                completion = _deactivationCompletion;
                _deactivationCompletion = null;
            }

            // 唤醒可能正在等待同一次停用的 Closing/OnExit 路径。
            completion?.TrySetResult(_lastDeactivateReply);
        }
    }

    private async Task<ProtectionActionReply?> DeactivateCoreAsync(int session, TimeSpan timeout)
    {
        ClientLog.WriteProtection($"第 {session} 次会话：调用 Agent DeactivateProtection（停止密钥服务，盒子锁定）…");

        using var cts = new CancellationTokenSource(timeout);

        try
        {
            lock (_sync)
            {
                _deactivateCalls++;
            }

            var reply = await _state.Client.DeactivateProtectionAsync(
                new ProtectionActionRequest { OperatorName = _state.Session?.UserName },
                cts.Token).ConfigureAwait(false);

            ClientLog.WriteProtection(reply.Success
                ? $"停用完成：Armed={reply.Armed}；{reply.Message}"
                : $"停用失败（Agent 如实回复）：{reply.Message}");

            return reply;
        }
        catch (OperationCanceledException)
        {
            RecordDeactivateFailure($"锁定超时：{timeout.TotalSeconds:0.#} 秒内 Agent 未完成停用，已放弃等待（退出不被阻塞）。");
            return null;
        }
        catch (Exception exception)
        {
            RecordDeactivateFailure("锁定失败：" + exception.Message);
            return null;
        }
    }

    private void RecordDeactivateFailure(string failure)
    {
        lock (_sync)
        {
            _lifecycleState = ProtectionLifecycleState.Failed;
            _lastFailure = failure;
            _message = failure;
            _lastActionUtc = DateTimeOffset.UtcNow;
        }

        ClientLog.WriteProtection(failure);
        NotifyStateChanged();
    }

    /// <summary>
    /// 同步等待一次停用（App.OnExit / 主窗口 Closing 用）：最多等 2~3 秒，
    /// 超时立即返回，绝不阻塞退出；真实 Agent 调用放在线程池，避免 UI 线程死锁。
    /// </summary>
    /// <returns>是否在时限内完成了停用（演示模式返回 true，因为没有需要停用的真实保护）。</returns>
    public bool DeactivateBlocking(TimeSpan timeout, out string message)
    {
        if (!IsRealAgent)
        {
            message = ModeText + "：未调用真实 Agent 的 DeactivateProtection。";
            ClientLog.WriteProtection("退出路径：" + message);
            return true;
        }

        var stopwatch = Stopwatch.StartNew();

        try
        {
            // 线程池执行：内部所有 await 都是 ConfigureAwait(false)，不会回到 UI 线程死等。
            var task = Task.Run(() => DeactivateAsync(timeout));
            var wait = timeout + TimeSpan.FromMilliseconds(300);

            if (!task.Wait(wait))
            {
                message = "停止保护超时：Agent 未在 " + timeout.TotalSeconds.ToString("0.#") +
                          " 秒内确认锁定，客户端继续退出（详见日志）。";
                ClientLog.WriteProtection("退出路径：" + message);
                return false;
            }

            message = LastFailure ?? Message;

            // DeactivateAsync 在“已有一个停用在进行中”的分支里等待超时后只返回上次回复，
            // 这时不能仅凭 LastFailure==null 就宣称锁定成功；必须看生命周期是否真的落到
            // Locked（没有激活过 = 无盒可锁，可以直接成功）。
            if (LastFailure is null && ActivateCallCount > 0 && State != ProtectionLifecycleState.Locked)
            {
                message = "锁定未确认：Agent 未在时限内完成停用，盒子可能仍处于解锁状态；" +
                          "Agent 会在最后一个 UI 连接断开 5 秒后兜底锁定。详见客户端日志。";
                ClientLog.WriteProtection("退出路径：" + message);
                return false;
            }

            ClientLog.WriteProtection(
                $"退出路径：停用{(LastFailure is null ? "成功" : "失败")}，用时 {stopwatch.ElapsedMilliseconds} ms；{message}");
            return LastFailure is null;
        }
        catch (Exception exception)
        {
            message = "停止保护失败：" + exception.Message;
            ClientLog.WriteProtection("退出路径：" + message);
            return false;
        }
    }

    /// <summary>
    /// 测试模式退出：同步等待 Agent 停止 ETL 并把 ETL + 日志写入包内 log。
    /// 必须放在 <see cref="DeactivateBlocking"/> 之后（ETL 要覆盖到 EncService 停止）；
    /// 最多等待 timeout，失败只写日志，不阻止进程退出（Agent 退出时还有兜底）。
    /// </summary>
    public bool EndTestSessionBlocking(TimeSpan timeout, out string message)
    {
        message = "";

        if (!IsRealAgent || !_state.Options.TestMode)
        {
            message = "非真实 Agent 或非测试模式：跳过 EndTestSession。";
            return true;
        }

        try
        {
            var task = Task.Run(() => _state.Client.EndTestSessionAsync(
                new TestSessionRequest { OperatorName = Environment.UserName },
                CancellationToken.None));

            if (!task.Wait(timeout))
            {
                message = "测试 ETL 收尾超时（" + timeout.TotalSeconds.ToString("0.#") +
                          " 秒）；Agent 退出时会兜底收尾。";
                ClientLog.WriteProtection("退出路径：" + message);
                return false;
            }

            var reply = task.Result;
            message = reply.Message;
            ClientLog.WriteProtection("退出路径：测试 ETL 收尾：" + message);
            return !string.IsNullOrWhiteSpace(reply.EtlPath);
        }
        catch (Exception exception)
        {
            message = "测试 ETL 收尾失败：" + exception.Message;
            ClientLog.WriteProtection("退出路径：" + message);
            return false;
        }
    }

    private void SkipInDemoMode(string action)
    {
        lock (_sync)
        {
            _lifecycleState = ProtectionLifecycleState.Demo;
            _message = _state.Options.IsScreenshotMode
                ? "截图模式：使用演示数据，不调用真实 Agent 的 " + action + "。"
                : "演示模式：不调用真实 Agent 的 " + action + "（界面会明确标注演示数据）。";
        }

        ClientLog.WriteProtection("跳过 " + action + "：" + ModeText + " 不连接真实 Agent。");
        NotifyStateChanged();
    }
}
