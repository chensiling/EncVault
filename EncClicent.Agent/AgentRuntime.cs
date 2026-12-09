using System.Diagnostics;
using System.Text.Json;
using EncClicent.Agent.Diagnostics;
using EncClicent.Agent.Ipc;
using EncClicent.Agent.Native;
using EncClicent.Agent.Protection;
using EncClicent.Contracts;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Json;
using EncClicent.Contracts.Models;
using EncClicent.Contracts.Util;

namespace EncClicent.Agent;

/// <summary>
/// Agent 的组合根：加载配置/状态、恢复审计链、准备默认应用目录与模拟服务、
/// 渲染启动策略、启动命名管道。生命周期只有三件事：Create → Start → Stop。
///
/// 线程模型：管道服务端是多连接的，每个连接一个线程池任务，所以业务状态
/// 用两把锁保护——<c>_stateSync</c> 保护会话/申请/已授权应用并负责原子保存，
/// <c>_configSync</c> 保护配置与策略渲染（渲染会写 policy.txt 和配置版本号）。
/// 锁内不做网络/等待操作；申请审批流水线里的 Task.Delay 都在锁外。
/// </summary>
internal sealed partial class AgentRuntime : IAsyncDisposable
{
    private readonly AgentPaths _paths;
    private readonly AgentOptions _options;
    private readonly AgentLog _log;
    private readonly JsonStore<AgentConfig> _configStore;
    private readonly JsonStore<AgentState> _stateStore;
    private readonly DeviceProbe _probe;
    private readonly AppIdentityFactory _identities;
    private readonly DefaultAppCatalog _catalog;
    private readonly AuditLog _audit;
    private readonly MockPolicyServer _mockServer;
    private readonly PolicyService _policy;
    private readonly ProtectionManager _protection;
    private readonly TestSessionManager _testSession;
    private readonly AgentCommandDispatcher _dispatcher;
    private readonly ServerClient _serverClient = new();
    private ServerView? _serverSummary;
    private string _serverSummaryKey = "";
    private DateTimeOffset _serverSummaryUtc = DateTimeOffset.MinValue;
    private ServerView? _lastOnlineServerSummary;

    // ---- server-disconnect watchdog (10 s grace, then kill trusted images) ----
    private const int ServerDisconnectGraceSeconds = 10;
    private readonly object _serverWatchSync = new();
    private readonly List<string> _lastTrustedPaths = new();
    private CancellationTokenSource? _serverWatchCts;
    private Task? _serverWatchTask;
    private DateTimeOffset _serverDownSince = DateTimeOffset.MinValue;
    private bool _serverDisconnectKilled;

    private readonly AgentRequestProcessor _requestProcessor;
    private readonly object _stateSync = new();
    private readonly object _configSync = new();

    // ---- UI 连接计数 + 自动锁盒（见 OnClientCountChanged / RunAutoLock） ----
    private readonly object _clientSync = new();
    private int _activeClientCount;
    private bool _stopping;
    private Timer? _autoLockTimer;

    private AgentPipeServer? _pipeServer;
    private bool _started;

    private AgentRuntime(
        AgentPaths paths,
        AgentOptions options,
        AgentLog log,
        JsonStore<AgentConfig> configStore,
        JsonStore<AgentState> stateStore,
        AgentConfig config,
        AgentState state,
        string policyFilePath,
        string effectivePipeName,
        AuditLog audit,
        DeviceProbe probe,
        AppIdentityFactory identities,
        DefaultAppCatalog catalog,
        MockPolicyServer mockServer)
    {
        _paths = paths;
        _options = options;
        _log = log;
        _configStore = configStore;
        _stateStore = stateStore;
        Config = config;
        State = state;
        PolicyFilePath = policyFilePath;
        EffectivePipeName = effectivePipeName;
        _audit = audit;
        _probe = probe;
        _identities = identities;
        _catalog = catalog;
        _mockServer = mockServer;
        _policy = new PolicyService(
            config,
            BuildTrustedCandidates,
            log,
            probe,
            policyFilePath,
            SaveConfigFromPolicyRender);

        // 保护生命周期（驱动/EncService）也由 Agent 托管：与策略渲染共用同一份
        // 配置和 policy.txt 路径，动作审计走同一套哈希链。
        _protection = new ProtectionManager(
            config,
            log,
            paths.DataDirectory,
            policyFilePath,
            RenderPolicy,
            (category, action, actor, target, result, detail) =>
                Audit(category, action, actor, Config.DeviceId, target, result, detail));

        // 测试模式 ETL：--test 时由 UI 通过管道开始/结束；Agent 退出时兜底收尾。
        _testSession = new TestSessionManager(log, paths.DataDirectory);

        _dispatcher = new AgentCommandDispatcher(this);
        _requestProcessor = new AgentRequestProcessor(_dispatcher, log);
    }

    /// <summary>Agent 配置（agent.config.json）。</summary>
    public AgentConfig Config { get; }

    /// <summary>Agent 运行状态（agent.state.json）。</summary>
    public AgentState State { get; }

    /// <summary>数据目录路径集合。</summary>
    public AgentPaths Paths => _paths;

    /// <summary>运行日志。</summary>
    public AgentLog Log => _log;

    /// <summary>policy.txt 的完整路径。</summary>
    public string PolicyFilePath { get; }

    /// <summary>实际监听的管道名。</summary>
    public string EffectivePipeName { get; }

    /// <summary>运行形态：console / service / selftest。</summary>
    public string AgentMode => _options.AgentMode;

    /// <summary>最近一次策略视图。</summary>
    public PolicyView CurrentPolicy => _policy.Current;

    /// <summary>保护生命周期管理器（命令层/CLI 输出用；UI 侧只通过快照看状态）。</summary>
    internal ProtectionManager Protection => _protection;

    /// <summary>Audit 日志实例（自测会直接重算哈希链，所以内部可见）。</summary>
    internal AuditLog AuditLog => _audit;

    /// <summary>默认应用目录实例（自测/诊断用）。</summary>
    internal DefaultAppCatalog Catalog => _catalog;

    /// <summary>加载并初始化 Agent。失败抛 <see cref="AgentException"/>（Program 打印后退出 1）。</summary>
    public static AgentRuntime Create(AgentPaths paths, AgentOptions options, AgentLog log)
    {
        if (!string.IsNullOrWhiteSpace(paths.DataDirectoryWarning))
        {
            log.Warn(paths.DataDirectoryWarning);
        }

        // ---- 配置 ----
        var configStore = new JsonStore<AgentConfig>(paths.ConfigPath, log, "agent.config.json");
        var config = configStore.Load();
        var beforeNormalize = JsonSerializer.Serialize(config, EncJson.Pretty);

        // ---- 包内 config.json（部署方写入的服务端连接；优先于 ProgramData） ----
        // --selftest 必须保持进程内模拟模式，不能被包内服务端配置改成 Remote。
        PackageConfig? packageConfig = null;
        var packageConfigPath = "";
        var packageConfigError = "";

        // 显式 --data-dir 视为隔离运行（验收/开发），不读部署配置。
        if (!options.SelfTest && string.IsNullOrWhiteSpace(options.DataDirectory))
        {
            packageConfig = PackageConfigLoader.TryLoad(AppContext.BaseDirectory, out packageConfigPath, out packageConfigError);

            if (!string.IsNullOrWhiteSpace(packageConfigError))
            {
                log.Warn($"包内配置读取失败（忽略，继续用本机配置）：{packageConfigPath}（{packageConfigError}）");
            }

            if (packageConfig?.Server is { } packageServer &&
                !string.IsNullOrWhiteSpace(packageServer.Url))
            {
                config.ServerUrl = packageServer.Url.Trim();
                config.ServerCertPin = (packageServer.CertPin ?? "").Trim();
                config.ServerEnrollCode = (packageServer.EnrollCode ?? "").Trim();

                if (packageServer.DeliveryEnabled.HasValue)
                {
                    config.ServerDeliveryEnabled = packageServer.DeliveryEnabled.Value;
                }

                log.Info(
                    $"已应用包内配置：{packageConfigPath}；服务端={config.ServerUrl}；" +
                    $"证书 pin={(string.IsNullOrWhiteSpace(config.ServerCertPin) ? "(空)" : "已配置")}；" +
                    $"注册码={(string.IsNullOrWhiteSpace(config.ServerEnrollCode) ? "(空)" : "已配置")}；" +
                    $"下发={(config.ServerDeliveryEnabled ? "开" : "关")}");
            }
            else if (!string.IsNullOrWhiteSpace(packageConfigPath))
            {
                log.Info($"包内配置未指定 server.url，保持本机配置：{packageConfigPath}");
            }
        }

        NormalizeConfig(config, options, paths, log);

        var policyFilePath = ResolvePolicyFilePath(options, paths, config);
        config.PolicyFilePath = policyFilePath;

        // ---- 状态 ----
        var stateStore = new JsonStore<AgentState>(paths.StatePath, log, "agent.state.json");
        var state = stateStore.Load();
        NormalizeState(state);

        // ---- 首次运行：继承既有 policy.txt 的 root=（不丢 dev-filter.ps1 的配置） ----
        var importedRoots = ImportExistingPolicyRoots(config, policyFilePath, log);

        // ---- CLI 覆盖管道名 ----
        var effectivePipeName = string.IsNullOrWhiteSpace(options.PipeName)
            ? (string.IsNullOrWhiteSpace(config.PipeName) ? ProductInfo.DefaultPipeName : config.PipeName)
            : options.PipeName;

        var audit = new AuditLog(paths.AuditDirectory, log);
        var probe = new DeviceProbe(log);
        var identities = new AppIdentityFactory(log);
        var catalog = new DefaultAppCatalog(identities, log);
        var mockServer = new MockPolicyServer(log);

        var runtime = new AgentRuntime(
            paths,
            options,
            log,
            configStore,
            stateStore,
            config,
            state,
            policyFilePath,
            effectivePipeName,
            audit,
            probe,
            identities,
            catalog,
            mockServer);

        var configChanged = importedRoots ||
                            !string.Equals(beforeNormalize, JsonSerializer.Serialize(config, EncJson.Pretty), StringComparison.Ordinal);

        runtime.Initialize(configChanged);
        return runtime;
    }

    /// <summary>初始化：落盘配置/状态、签发模拟策略、启动渲染并写启动审计。</summary>
    private void Initialize(bool configChanged)
    {
        // 模拟服务快照（版本持久化递增）。
        var snapshotChanged = _mockServer.EnsureSnapshot(Config, State, _catalog.GetDefaultAllowIds(), force: false);

        lock (_configSync)
        {
            if (configChanged)
            {
                _configStore.Save(Config);
            }
            else if (!_configStore.Exists)
            {
                _configStore.Save(Config);
            }
        }

        lock (_stateSync)
        {
            if (snapshotChanged)
            {
                _stateStore.Save(State);
            }
            else if (!_stateStore.Exists)
            {
                // 第一次运行就把状态文件建出来，UI/运维能直接看到它。
                _stateStore.Save(State);
            }
        }

        if (snapshotChanged)
        {
            _log.Info($"本地模拟服务策略版本：{State.ServerPolicy?.PolicyVersion}");
        }

        var policy = RenderPolicy("Agent 启动");

        Audit(
            AuditCategory.Device,
            "Agent 启动",
            "SYSTEM",
            Config.DeviceId,
            _paths.DataDirectory,
            "成功",
            $"运行模式={AgentMode}；管道={EffectivePipeName}；策略文件={PolicyFilePath}；" +
            $"策略状态={policy.State}；服务端={Config.ServerMode}；开发模式={Config.DevMode}");

        _log.Info(
            $"Agent 启动完成：数据目录={_paths.DataDirectory}；管道={EffectivePipeName}；" +
            $"策略文件={PolicyFilePath}；策略状态={policy.State}；服务端={Config.ServerMode}；开发模式={Config.DevMode}");
    }

    /// <summary>启动命名管道服务端。</summary>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        _ = cancellationToken;

        if (_started)
        {
            return Task.CompletedTask;
        }

        _started = true;
        _pipeServer = new AgentPipeServer(
            EffectivePipeName,
            _requestProcessor.ProcessAsync,
            _log,
            OnClientConnected,
            OnClientCountChanged);
        _pipeServer.Start();
        StartServerDisconnectWatcher();

        _log.Info($"Agent 已就绪：监听管道 \\\\.\\pipe\\{EffectivePipeName}");
        _log.Info(
            $"保护生命周期：ManageProtection={Config.ManageProtection}；LockBoxOnClientExit={Config.LockBoxOnClientExit}；" +
            $"驱动路径={(string.IsNullOrWhiteSpace(Config.DriverSysPath) ? "(自动查找 driver\\DrvEncVault.sys)" : Config.DriverSysPath)}；" +
            $"密钥服务路径={(string.IsNullOrWhiteSpace(Config.KeyServiceExePath) ? "(自动查找 driver\\EncService.exe)" : Config.KeyServiceExePath)}；" +
            $"KEK 模式={(Config.KeyServiceUseDevKey ? "--dev-key（测试 KEK）" : "DPAPI")}");
        return Task.CompletedTask;
    }

    /// <summary>
    /// 优雅停止：先按需停掉 EncService 锁盒（Agent 停止后不该留下解锁的盒子），
    /// 再关闭管道连接、保存状态、写停止审计。
    /// 顺序原因：管道关闭会触发连接数变化回调，必须先置 _stopping 让自动锁盒
    /// 不再抢跑；而保存状态要包含保护收尾的结果。
    /// </summary>
    public async Task StopAsync()
    {
        if (!_started)
        {
            return;
        }

        _started = false;
        StopServerDisconnectWatcher();

        lock (_clientSync)
        {
            _stopping = true;
            DisposeAutoLockTimerLocked();
        }

        var wasArmed = _protection.IsArmed;
        var wasUnlocked = _protection.IsProtectionUnlocked();

        // ---- 保护收尾：盒子处于解锁态且 LockBoxOnClientExit 时先停 EncService（驱动保持加载） ----
        // 判定用"实际是否解锁"而不是本进程内存标记：EncService 可能是上一个 Agent
        // 实例/运维脚本启动的，Agent 停止时同样要把盒子锁上（驱动不卸载）。
        if (IsProtectionHostMode && Config.ManageProtection && wasUnlocked)
        {
            if (Config.LockBoxOnClientExit)
            {
                _log.Info("Agent 停止：保护处于激活状态，先停止 EncService 锁盒（驱动保持加载）...");
                var result = _protection.Deactivate(
                    "SYSTEM（Agent 停止）",
                    "Agent 停止",
                    "Agent 停止，自动锁盒");

                Audit(
                    AuditCategory.Device,
                    "Agent 停止时锁盒",
                    "SYSTEM",
                    Config.DeviceId,
                    ProductInfo.KeyServiceProcessName,
                    result.Success ? "成功" : "失败",
                    result.Message);
            }
            else
            {
                _log.Warn("Agent 停止时保护仍处于激活状态（LockBoxOnClientExit=false）：盒子保持解锁，EncService 不会由 Agent 停止。");
            }
        }

        // 测试模式兜底：UI 崩溃/没有显式调用 EndTestSession 时，Agent 停止前仍要把
        // ETL 和日志收进包的 log\session-<stamp>\；End 是幂等的。
        if (_testSession.IsActive)
        {
            var testResult = _testSession.End();
            _log.Info("Agent 停止时收尾测试 ETL：" + testResult.Message);
        }

        if (_pipeServer is not null)
        {
            await _pipeServer.DisposeAsync().ConfigureAwait(false);
            _pipeServer = null;
        }

        try
        {
            lock (_stateSync)
            {
                _stateStore.Save(State);
            }
        }
        catch (AgentException exception)
        {
            _log.Error("停止时保存状态失败", exception);
        }

        Audit(
            AuditCategory.Device,
            "Agent 停止",
            "SYSTEM",
            Config.DeviceId,
            _paths.DataDirectory,
            "成功",
            $"运行模式={AgentMode}；审计链尾序号={_audit.CurrentSequence}；" +
            $"保护激活(本进程)={wasArmed}；盒子解锁(停止前)={wasUnlocked}；盒子解锁(停止后)={_protection.IsProtectionUnlocked()}；" +
            $"最近驱动路径={_protection.LastDriverSysPath}");

        _log.Info("Agent 已停止。");
    }

    private void StartServerDisconnectWatcher()
    {
        if (!IsProtectionHostMode || _serverWatchTask is not null)
        {
            return;
        }

        _serverWatchCts = new CancellationTokenSource();
        _serverWatchTask = Task.Run(() => WatchServerDisconnectAsync(_serverWatchCts.Token));
    }

    private void StopServerDisconnectWatcher()
    {
        try
        {
            _serverWatchCts?.Cancel();
            _serverWatchTask?.Wait(2000);
        }
        catch
        {
        }
        finally
        {
            _serverWatchCts?.Dispose();
            _serverWatchCts = null;
            _serverWatchTask = null;
        }
    }

    /// <summary>
    /// 10 秒连不上服务端：驱动会在 lease 里锁盒，Agent 再强关服务端 trusted 列表里的
    /// 进程，避免已经打开的 B 像/内存里的明文继续可见。只在曾经成功连接并拿到过
    /// trusted 列表后才会强关，避免把启动时的配置错误变成误杀。
    /// </summary>
    private async Task WatchServerDisconnectAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                AgentConfig config;

                lock (_configSync)
                {
                    config = CloneConfig(Config);
                }

                if (string.IsNullOrWhiteSpace(config.ServerUrl))
                {
                    lock (_serverWatchSync)
                    {
                        _serverDownSince = DateTimeOffset.MinValue;
                        _serverDisconnectKilled = false;
                        _lastTrustedPaths.Clear();
                    }
                }
                else
                {
                    var summary = await Task.Run(
                        () => _serverClient.GetSummary(config),
                        cancellationToken).ConfigureAwait(false);

                    if (summary.IsOnline)
                    {
                        lock (_serverWatchSync)
                        {
                            _lastTrustedPaths.Clear();
                            _lastTrustedPaths.AddRange(summary.TrustedPaths);
                            _serverDownSince = DateTimeOffset.MinValue;
                            _serverDisconnectKilled = false;
                        }
                    }
                    else if (string.Equals(summary.State, "error", StringComparison.OrdinalIgnoreCase))
                    {
                        var now = DateTimeOffset.UtcNow;
                        bool shouldKill = false;
                        var paths = new List<string>();

                        lock (_serverWatchSync)
                        {
                            if (_serverDownSince == DateTimeOffset.MinValue)
                            {
                                _serverDownSince = now;
                            }

                            if (!_serverDisconnectKilled &&
                                (now - _serverDownSince).TotalSeconds >= ServerDisconnectGraceSeconds)
                            {
                                _serverDisconnectKilled = true;
                                shouldKill = true;
                                paths.AddRange(_lastTrustedPaths);
                            }
                        }

                        if (shouldKill)
                        {
                            KillTrustedProcesses(paths);
                        }
                    }
                }
            }
            catch
            {
                // The watchdog is best effort; the lease path is authoritative.
            }

            try
            {
                await Task.Delay(1000, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private void KillTrustedProcesses(IReadOnlyList<string> trustedPaths)
    {
        var trusted = trustedPaths
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Select(path => path.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (trusted.Count == 0)
        {
            _log.Warn("服务端断线强关：没有可用的 trusted 快照，跳过进程终止。");
            return;
        }

        var killed = new List<string>();
        var failed = new List<string>();
        var trustedLeaves = trusted
            .Select(item => Path.GetFileName(item))
            .Where(item => !string.IsNullOrWhiteSpace(item))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var process in Process.GetProcesses())
        {
            try
            {
                // Cheap pre-filter by image leaf name: a process we cannot
                // even read is almost never one of our trusted images, and
                // counting every access-denied system process as a kill
                // failure made the audit noisy (135 failures in the test).
                var processLeaf = process.ProcessName + ".exe";

                if (!trustedLeaves.Contains(processLeaf))
                {
                    continue;
                }

                var path = process.MainModule?.FileName;

                if (string.IsNullOrWhiteSpace(path))
                {
                    continue;
                }

                var leaf = Path.GetFileName(path);

                if (string.Equals(leaf, "EncClicent.Agent.exe", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(leaf, "EncClicent.exe", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(leaf, ProductInfo.KeyServiceProcessName + ".exe", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!trusted.Any(item => string.Equals(item, path, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                process.Kill();
                killed.Add(path);
                _log.Warn($"服务端断线强关：已终止 {path}（PID {process.Id}）");
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or
                    System.ComponentModel.Win32Exception or
                    NotSupportedException)
            {
                failed.Add($"{process.ProcessName}:{exception.Message}");
            }
            finally
            {
                process.Dispose();
            }
        }

        Audit(
            AuditCategory.Device,
            "服务端断线强关",
            "SYSTEM",
            Config.DeviceId,
            string.Join(";", trusted),
            failed.Count == 0 ? "成功" : "部分失败",
            $"宽限={ServerDisconnectGraceSeconds}s；已终止={killed.Count}；失败={failed.Count}" +
            (killed.Count > 0 ? "；进程=" + string.Join(";", killed) : "") +
            (failed.Count > 0 ? "；失败=" + string.Join(";", failed) : ""));

        _log.Warn($"服务端断线强关完成：终止 {killed.Count} 个 trusted 进程，失败 {failed.Count} 个。");
    }

    /// <summary>只有控制台/服务形态才托管保护生命周期；--exec/--selftest 是一次性进程，不能激活后又立刻锁盒。</summary>
    private bool IsProtectionHostMode => AgentMode is "console" or "service";

    private void OnClientConnected(PipeClientIdentity identity)
    {
        Audit(
            AuditCategory.Auth,
            "UI 连接",
            identity.Describe(),
            Config.DeviceId,
            EffectivePipeName,
            "成功",
            $"管理员={identity.IsAdministrator}；进程={identity.ProcessName}；PID={identity.ProcessId}");
    }

    /// <summary>
    /// 活跃 UI 连接数变化（管道服务端在连接建立/断开时回调）。这是"客户端退出
    /// 就锁盒"的触发点：最后一个连接断开后给 5 秒宽限（UI 重启/重连很常见，
    /// 立刻锁盒会让用户看到盒子反复开关），宽限到期仍为 0 才停 EncService。
    /// 新连接到达立即取消 Timer。
    /// </summary>
    private void OnClientCountChanged(int activeCount)
    {
        lock (_clientSync)
        {
            _activeClientCount = activeCount;

            if (_stopping)
            {
                return;
            }

            if (activeCount > 0)
            {
                if (_autoLockTimer is not null)
                {
                    _log.Info($"新的客户端连接（活跃 {activeCount} 个）：取消自动锁盒计时。");
                    DisposeAutoLockTimerLocked();
                }
                else
                {
                    _log.Info($"客户端连接数：{activeCount}");
                }

                return;
            }

            _log.Info("客户端连接数：0");

            if (!Config.ManageProtection || !Config.LockBoxOnClientExit || !_protection.IsProtectionUnlocked())
            {
                return;
            }

            DisposeAutoLockTimerLocked();
            _log.Info(
                $"最后一个客户端已断开：{ProtectionManager.AutoLockGraceSeconds} 秒后自动锁盒" +
                "（停止 EncService，驱动保持加载）...");

            _autoLockTimer = new Timer(
                static state => ((AgentRuntime)state!).RunAutoLock(),
                this,
                TimeSpan.FromSeconds(ProtectionManager.AutoLockGraceSeconds),
                Timeout.InfiniteTimeSpan);
        }
    }

    /// <summary>
    /// 宽限期到期：仍无客户端且保护仍激活才停 EncService。整个动作由
    /// ProtectionManager 串行化，与显式 DeactivateProtection 并发时也不会重复出错。
    /// </summary>
    private void RunAutoLock()
    {
        try
        {
            lock (_clientSync)
            {
                if (_stopping)
                {
                    return;
                }

                if (_activeClientCount > 0)
                {
                    _log.Info($"自动锁盒取消：宽限期内已有 {_activeClientCount} 个客户端连接。");
                    return;
                }

                DisposeAutoLockTimerLocked();
            }

            if (!_protection.IsProtectionUnlocked())
            {
                _log.Info("自动锁盒跳过：盒子已处于锁定状态（驱动未加载或 EncService 未运行）。");
                return;
            }

            _log.Info("自动锁盒：宽限期结束且无客户端连接，停止 EncService（驱动保持加载）...");
            var result = _protection.Deactivate(
                "SYSTEM（自动锁盒）",
                "无活跃 UI 连接",
                "客户端全部退出，自动锁盒");

            Audit(
                AuditCategory.Device,
                "自动锁盒",
                "SYSTEM（自动锁盒）",
                Config.DeviceId,
                ProductInfo.KeyServiceProcessName,
                result.Success ? "成功" : "失败",
                result.Message);
        }
        catch (Exception exception)
        {
            _log.Error("自动锁盒失败", exception);
        }
    }

    private void DisposeAutoLockTimerLocked()
    {
        _autoLockTimer?.Dispose();
        _autoLockTimer = null;
    }

    /// <summary>按当前配置与状态组装完整快照（UI 每个页面只依赖这一次调用）。</summary>
    public DashboardSnapshot BuildSnapshot(PipeClientIdentity caller)
    {
        var status = _probe.Probe(Config, PolicyFilePath, AgentMode, EffectivePipeName, caller.IsAdministrator);

        // 保护生命周期三项：Armed 取实际探测结果（驱动运行 + 密钥服务运行 = 盒子
        // 解锁），不是只看内存标记——外部脚本也可能把保护就绪；Message 说明是谁在
        // 管理、本 Agent 是否激活过、还缺什么。UI 只显示这三个字段，不自己探测。
        var protection = _protection.Describe(status);
        status.ProtectionManaged = Config.ManageProtection;
        status.ProtectionArmed = protection.Armed;
        status.ProtectionMessage = protection.Message;

        var boxSweep = EncClicent.Agent.Protection.BoxSweepStatus.Read(PolicyFilePath, status, _policy.Current, _log);

        List<ManagedApp> managedApps;
        List<ApprovalRequest> approvals;
        LoginSession? session;
        PolicySnapshot? serverPolicy;

        lock (_stateSync)
        {
            managedApps = State.ManagedApps.ToList();
            approvals = State.Approvals.ToList();
            session = State.Session;
            serverPolicy = State.ServerPolicy;
        }

        AgentConfig configClone;

        lock (_configSync)
        {
            configClone = CloneConfig(Config);
        }

        return new DashboardSnapshot
        {
            Status = status,
            Policy = _policy.Current,
            BoxSweep = boxSweep,
            DefaultApps = _catalog.GetViews().ToList(),
            ManagedApps = managedApps
                .OrderByDescending(app => app.CreatedUtc)
                .ToList(),
            Approvals = approvals
                .OrderByDescending(request => request.CreatedUtc)
                .Take(200)
                .ToList(),
            RecentAudit = _audit.Query(new AuditQuery { Take = 200 }),
            RecentDenials = EventFeed.ReadRecent(PolicyFilePath),
            RecentFileOperations = FileOperationFeed.ReadRecent(PolicyFilePath),
            Config = configClone,
            Server = GetServerSummaryCached(),
            ServerPolicy = serverPolicy,
            Session = session,
            GeneratedUtc = DateTimeOffset.UtcNow,
            AgentVersion = ProductInfo.Version,
        };
    }

    /// <summary>服务器只读摘要（缓存 10 秒，避免 UI 轮询把每个快照都卡在 HTTP 上）。</summary>
    private ServerView GetServerSummaryCached()
    {
        var key = (Config.ServerUrl ?? "").Trim() + "|" + (Config.ServerCertPin ?? "").Trim();

        if (_serverSummary is not null &&
            string.Equals(_serverSummaryKey, key, StringComparison.Ordinal) &&
            DateTimeOffset.UtcNow - _serverSummaryUtc < TimeSpan.FromSeconds(10))
        {
            return _serverSummary;
        }

        var summary = _serverClient.GetSummary(Config);
        _serverSummary = summary;
        _serverSummaryKey = key;
        _serverSummaryUtc = DateTimeOffset.UtcNow;

        if (summary.IsOnline)
        {
            _lastOnlineServerSummary = CloneServerView(summary);
        }
        else if (_lastOnlineServerSummary is not null)
        {
            //
            // Keep the last files/trusted snapshot visible while the server is
            // unreachable; the UI paints those rows red instead of dropping
            // them. State/message still say "error" so no stale row is
            // mistaken for a live server response.
            //
            var cached = CloneServerView(_lastOnlineServerSummary);
            cached.Url = summary.Url;
            cached.State = summary.State;
            cached.Message = summary.Message;
            cached.CheckedUtc = summary.CheckedUtc;
            summary = cached;
            _serverSummary = summary;
        }

        return summary;
    }

    private static ServerView CloneServerView(ServerView source)
    {
        return JsonSerializer.Deserialize<ServerView>(
                   JsonSerializer.SerializeToUtf8Bytes(source, EncJson.Compact),
                   EncJson.Compact)
               ?? new ServerView();
    }

    /// <summary>强制刷新一次服务器摘要（UI 的服务器页/CLI 用）。</summary>
    public ServerSummaryReply GetServerSummary(PipeClientIdentity caller)
    {
        _serverSummary = null;
        return new ServerSummaryReply { Server = GetServerSummaryCached() };
    }

    /// <summary>重新渲染策略（串行化：配置锁 + PolicyService 自己的渲染锁）。</summary>
    internal PolicyView RenderPolicy(string reason)
    {
        lock (_configSync)
        {
            return _policy.Render(reason);
        }
    }

    /// <summary>可信镜像候选 = 已安装默认应用可执行文件 + 有效 ManagedApp。</summary>
    private IReadOnlyList<TrustedImageCandidate> BuildTrustedCandidates()
    {
        var candidates = new List<TrustedImageCandidate>(_catalog.GetTrustedCandidates());

        lock (_stateSync)
        {
            foreach (var app in State.ManagedApps)
            {
                if (!app.IsActive || string.IsNullOrWhiteSpace(app.Identity.ImagePath))
                {
                    continue;
                }

                candidates.Add(new TrustedImageCandidate
                {
                    DosPath = app.Identity.ImagePath,
                    AppName = app.Identity.DisplayName,
                    Source = "显式授权",
                });
            }
        }

        return candidates;
    }

    /// <summary>策略渲染成功后保存配置（LocalPolicyVersion/LastPolicyPublishUtc 变了）。</summary>
    private void SaveConfigFromPolicyRender()
    {
        lock (_configSync)
        {
            _configStore.Save(Config);
        }
    }

    /// <summary>写审计；审计失败不反向阻断业务（错误已写日志），但绝不悄悄吞掉。</summary>
    internal AuditEvent? Audit(
        AuditCategory category,
        string action,
        string actor,
        string deviceId,
        string target,
        string result,
        string detail = "")
    {
        try
        {
            return _audit.Append(category, action, actor, deviceId, target, result, detail);
        }
        catch (AgentException exception)
        {
            _log.Error($"审计写入失败（{category}/{action}）：{exception.Message}");
            return null;
        }
    }

    private void SaveStateLocked()
    {
        _stateStore.Save(State);
    }

    private LoginSession? GetSession()
    {
        lock (_stateSync)
        {
            return State.Session;
        }
    }

    private string SessionUserName()
    {
        return GetSession()?.UserName ?? "未登录用户";
    }

    private static string NewDecisionId() => "mock-" + Guid.NewGuid().ToString("N")[..16];

    private static AgentConfig CloneConfig(AgentConfig config)
    {
        return JsonSerializer.Deserialize<AgentConfig>(
                   JsonSerializer.SerializeToUtf8Bytes(config, EncJson.Compact),
                   EncJson.Compact)
               ?? new AgentConfig();
    }

    private static void NormalizeConfig(AgentConfig config, AgentOptions options, AgentPaths paths, AgentLog log)
    {
        if (string.IsNullOrWhiteSpace(config.DeviceId) ||
            !config.DeviceId.StartsWith("DEV-", StringComparison.OrdinalIgnoreCase) ||
            config.DeviceId.Length != "DEV-".Length + 12)
        {
            config.DeviceId = "DEV-" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
        }

        if (string.IsNullOrWhiteSpace(config.DeviceName))
        {
            config.DeviceName = Environment.MachineName;
        }

        if (string.IsNullOrWhiteSpace(config.TenantId))
        {
            config.TenantId = "dev-tenant";
        }

        config.BoxRootDosPaths ??= new List<string>();
        config.BoxRootDosPaths = config.BoxRootDosPaths
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Select(PolicyPath.NormalizeDosPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();


        if (config.OfflineTtlHours is <= 0 or > 720)
        {
            config.OfflineTtlHours = 24;
        }

        if (string.IsNullOrWhiteSpace(config.PipeName))
        {
            config.PipeName = ProductInfo.DefaultPipeName;
        }

        if (!string.IsNullOrWhiteSpace(options.PipeName))
        {
            config.PipeName = options.PipeName;
        }

        if (options.DevMode)
        {
            config.DevMode = true;
        }

        // 服务端形态由地址推导：有地址=远程（尚未接入），无地址=本地模拟服务。
        config.ServerMode = string.IsNullOrWhiteSpace(config.ServerUrl)
            ? ServerMode.Mock
            : ServerMode.Remote;

        config.DataDirectory = paths.DataDirectory;
        config.ServerUrl = config.ServerUrl?.Trim() ?? "";

        // ---- 保护生命周期（2026-10-24 新增字段；老配置文件没有它们时用默认值：
        //      ManageProtection=true / KeyServiceUseDevKey=true / LockBoxOnClientExit=true） ----
        config.DriverSysPath = NormalizeConfiguredBinaryPath(config.DriverSysPath, "DriverSysPath", log);
        config.KeyServiceExePath = NormalizeConfiguredBinaryPath(config.KeyServiceExePath, "KeyServiceExePath", log);

        if (config.KeyServiceUseDevKey && !config.DevMode)
        {
            // 不强行改值：--dev-key 与测试语料（make-encrypted-file.ps1 封装的
            // 测试 KEK）配套，验收 VM 需要它；生产部署应显式关闭。只提示。
            log.Warn("保护生命周期：KeyServiceUseDevKey=true（EncService 使用 phase-3 测试 KEK）。生产部署应改为 false 以使用 DPAPI 保护的 KEK。");
        }

        if (string.Equals(options.AgentMode, "selftest", StringComparison.OrdinalIgnoreCase))
        {
            // 自测是临时目录 + 可能非管理员，且验收硬约束是"绝不尝试装驱动/起服务"：
            // 强制关闭托管后，ActivateProtection/DeactivateProtection 会明确拒绝
            // （自测里也断言这一点），保护管理器不会有任何真实副作用。
            config.ManageProtection = false;
            log.Info("自测模式：已强制 ManageProtection=false（自测进程绝不安装/加载驱动、也不启动 EncService）。");
        }
    }

    /// <summary>
    /// 规范化配置里手工填写的驱动/服务路径。相对路径按 Agent 可执行文件目录解析，
    /// 而不是当前工作目录——服务形态的 CWD 是 %SystemRoot%\System32，按 CWD
    /// 解析会让同一份配置在控制台与服务下指向不同文件。
    /// </summary>
    private static string NormalizeConfiguredBinaryPath(string value, string fieldName, AgentLog log)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "";
        }

        var trimmed = value.Trim();

        try
        {
            var fullPath = Path.IsPathRooted(trimmed)
                ? Path.GetFullPath(trimmed)
                : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, trimmed));

            return fullPath;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            log.Warn(
                $"agent.config.json 的 {fieldName} 路径无效（{value}：{exception.Message}），" +
                "已清空该字段，改由 Agent 按 VM 包布局自动查找。");
            return "";
        }
    }

    private static void NormalizeState(AgentState state)
    {
        state.Approvals ??= new List<ApprovalRequest>();
        state.ManagedApps ??= new List<ManagedApp>();
        state.DeniedSha256 ??= new List<string>();

        state.DeniedSha256 = state.DeniedSha256
            .Where(sha => !string.IsNullOrWhiteSpace(sha))
            .Select(sha => sha.Trim().ToLowerInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        foreach (var request in state.Approvals)
        {
            request.Identity ??= new AppIdentity();
        }

        foreach (var app in state.ManagedApps)
        {
            app.Identity ??= new AppIdentity();
        }
    }

    private static string ResolvePolicyFilePath(AgentOptions options, AgentPaths paths, AgentConfig config)
    {
        if (!string.IsNullOrWhiteSpace(options.PolicyFile))
        {
            return Path.GetFullPath(options.PolicyFile);
        }

        if (!string.IsNullOrWhiteSpace(config.PolicyFilePath))
        {
            return Path.GetFullPath(config.PolicyFilePath);
        }

        return AgentPaths.DefaultPolicyFilePath(options, paths);
    }

    /// <summary>
    /// 首次运行继承既有 policy.txt 的 root=：开发机/VM 上常先用
    /// tools\dev-filter.ps1 policy -Roots 配置驱动，如果 Agent 启动就用空配置
    /// 覆写策略文件，盒子会静默关闭。这里只导入 root=；trusted= 列表由
    /// Agent 根据默认应用/已授权应用重新生成（日志里明确提示）。
    /// </summary>
    private static bool ImportExistingPolicyRoots(AgentConfig config, string policyFilePath, AgentLog log)
    {
        if (config.BoxRootDosPaths.Count > 0 || !File.Exists(policyFilePath))
        {
            return false;
        }

        var roots = PolicyFileParser.ReadRoots(policyFilePath, log);

        if (roots.Count == 0)
        {
            return false;
        }

        foreach (var devicePath in roots)
        {
            var dosPath = PolicyPath.TryToDosPath(devicePath) ?? devicePath;
            var normalized = PolicyPath.NormalizeDosPath(dosPath);

            if (!config.BoxRootDosPaths.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                config.BoxRootDosPaths.Add(normalized);
            }
        }

        log.Warn(
            $"检测到既有 policy.txt：已导入 {config.BoxRootDosPaths.Count} 个 root=（{string.Join("; ", config.BoxRootDosPaths)}）。" +
            "trusted= 列表将由 Agent 依据默认应用/已授权应用重新生成，dev-filter.ps1 手工添加的 trusted= 不会保留。");
        return true;
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
    }
}
