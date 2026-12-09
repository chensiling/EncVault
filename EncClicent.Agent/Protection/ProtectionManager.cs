using EncClicent.Contracts;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent.Protection;

/// <summary>
/// 保护生命周期动作的审计出口。由 <see cref="AgentRuntime"/> 注入（它负责把
/// deviceId / 审计哈希链处理好），ProtectionManager 只描述"谁做了什么、结果如何"。
/// 审计失败不能反向阻断保护动作——但 AgentRuntime 的 Audit 自己会记日志，不会静默吞。
/// </summary>
internal delegate void ProtectionAudit(
    AuditCategory category,
    string action,
    string actor,
    string target,
    string result,
    string detail);

/// <summary>一次激活/停用动作的结果（命令层再补上 DeviceStatus/PolicyView 返回给 UI）。</summary>
internal sealed class ProtectionActionResult
{
    public bool Success { get; set; }

    public string Message { get; set; } = "";

    /// <summary>动作后刷新过的策略视图；null 表示未能刷新（仍可用 CurrentPolicy）。</summary>
    public PolicyView? Policy { get; set; }

    /// <summary>本次解析到的驱动文件（失败时为空，便于 --exec 输出定位过程）。</summary>
    public string DriverSysPath { get; set; } = "";

    /// <summary>本次解析到的密钥服务可执行文件。</summary>
    public string KeyServiceExePath { get; set; } = "";

    public int KeyServiceProcessId { get; set; }

    /// <summary>策略状态刷新失败（不影响"已解锁/已锁定"的判定，但要在 Message 里如实说明）。</summary>
    public bool PolicyRefreshFailed { get; set; }
}

/// <summary>
/// 保护生命周期管理器：驱动安装/加载 + 密钥服务启停的组合语义。它是"盒子解锁/
/// 锁定"的唯一实现，UI 的登录/退出、<c>--exec activate-protection</c>、
/// 最后一个连接断开后的自动锁盒都走同一份代码。
///
/// 保护语义（为什么这样定义）：
///   * 激活 = 驱动已安装（缺则安装）并加载 + EncService 已启动。先渲染 policy.txt，
///     让密钥服务启动后读到的是当前策略（它以 1 秒轮询读文件并下发给驱动）。
///   * 停用 = 停止 EncService，盒子进入 fail closed 锁定（驱动对加密文件一律拒绝）。
///     **驱动保持加载**：只要过滤器还在，盒内目录就仍然被拦截——锁盒期间写入的
///     文件仍会被加密/拒绝；卸载驱动会让盒子里的目录退化成普通目录，明文可能
///     直接落盘，这正是本项目要避免的。
///   * 任何一步失败都如实返回中文原因，绝不"部分成功却报成功"。激活失败时可能
///     已经加载了驱动（例如随后找不到 EncService.exe），此时盒子仍处于锁定状态，
///     消息里会明确说明"驱动已加载但密钥服务不在 → 仍然 fail closed"。
///
/// 线程安全：整个激活/停用过程在 <c>_gate</c> 内串行（同一时刻不可能有两个线程
/// 同时装驱动/起服务）；状态读取（IsArmed/Describe）只做短锁拷贝，不会被
/// 1.5 秒的服务启动等待阻塞。激活流程内部会调用 RenderPolicy（配置锁），
/// 调用方不得持有配置锁再调用本类（否则锁顺序会反过来）。
/// </summary>
internal sealed class ProtectionManager
{
    /// <summary>最后一个客户端断开后的自动锁盒宽限期（与 AgentRuntime 的 Timer 共用）。</summary>
    public const int AutoLockGraceSeconds = 5;

    private readonly AgentConfig _config;
    private readonly AgentLog _log;
    private readonly Func<string, PolicyView> _renderPolicy;
    private readonly ProtectionAudit _audit;
    private readonly DriverInstaller _driver;
    private readonly KeyServiceHost _keyService;
    private readonly object _gate = new();

    private bool _armed;
    private bool _ownsKeyService;
    private bool _lastActionFailed;
    private int _keyServiceProcessId;
    private string _lastMessage = "";
    private string _lastDriverSysPath = "";
    private string _lastKeyServiceExePath = "";

    public ProtectionManager(
        AgentConfig config,
        AgentLog log,
        string dataDirectory,
        string policyFilePath,
        Func<string, PolicyView> renderPolicy,
        ProtectionAudit audit)
    {
        _config = config;
        _log = log;
        _renderPolicy = renderPolicy;
        _audit = audit;
        _driver = new DriverInstaller(log);
        _keyService = new KeyServiceHost(config, log, dataDirectory, policyFilePath);
    }

    /// <summary>本 Agent 实例是否已激活保护（自动锁盒/Agent 停止收尾的判定依据）。</summary>
    public bool IsArmed
    {
        get
        {
            lock (_gate)
            {
                return _armed;
            }
        }
    }

    /// <summary>本 Agent 是否启动了密钥服务（false = 复用了外部进程）。</summary>
    public bool OwnsKeyService
    {
        get
        {
            lock (_gate)
            {
                return _ownsKeyService;
            }
        }
    }

    /// <summary>最近一次解析到的驱动路径（--exec 输出用）。</summary>
    public string LastDriverSysPath
    {
        get
        {
            lock (_gate)
            {
                return _lastDriverSysPath;
            }
        }
    }

    /// <summary>最近一次解析到的密钥服务路径（--exec 输出用）。</summary>
    public string LastKeyServiceExePath
    {
        get
        {
            lock (_gate)
            {
                return _lastKeyServiceExePath;
            }
        }
    }

    /// <summary>本 Agent 当前/上次启动的密钥服务 PID；0 表示没有由它启动的进程。</summary>
    public int KeyServiceProcessId
    {
        get
        {
            lock (_gate)
            {
                return _keyServiceProcessId;
            }
        }
    }

    /// <summary>
    /// 保护当前是否真的处于解锁态（驱动已加载 + EncService 在运行）。自动锁盒与
    /// Agent 停止收尾都用它判定，而不是只看本进程的内存标记：EncService 可能是
    /// 上一个 Agent 实例或运维脚本启动的，客户端退出/Agent 停止时同样要把盒子
    /// 锁上——"不是本进程启动的"不能成为留一个解锁盒子的理由。
    /// 只在连接数变化/停止时调用（SCM 查询 + 进程枚举），不进每秒快照。
    /// </summary>
    public bool IsProtectionUnlocked()
    {
        if (!_config.ManageProtection)
        {
            return false;
        }

        return _driver.QueryState().Running && KeyServiceHost.TryGetRunningProcessId(out _);
    }

    /// <summary>
    /// 激活保护。先定位二进制（失败时立刻返回，不留下半套策略/服务状态），
    /// 再渲染 policy.txt，然后安装（如缺）并加载驱动，最后启动 EncService。
    /// </summary>
    public ProtectionActionResult Activate(string actor, string callerDescription)
    {
        lock (_gate)
        {
            var result = new ProtectionActionResult();
            var wasArmed = _armed;

            // ---- 1. 定位二进制。放在最前面：主机/没打包 driver\ 时立刻给出明确失败 ----
            var agentDirectory = AppContext.BaseDirectory;
            var driverPath = ProtectionBinaryLocator.FindDriver(_config.DriverSysPath, agentDirectory, out var driverError);
            _lastDriverSysPath = driverPath ?? "";

            if (driverPath is null)
            {
                return FailLocked(result, actor, callerDescription, driverError, "保护激活", wasArmed);
            }

            var keyExePath = ProtectionBinaryLocator.FindKeyService(_config.KeyServiceExePath, agentDirectory, out var keyError);
            _lastKeyServiceExePath = keyExePath ?? "";

            if (keyExePath is null)
            {
                return FailLocked(result, actor, callerDescription, keyError, "保护激活", wasArmed);
            }

            result.DriverSysPath = driverPath;
            result.KeyServiceExePath = keyExePath;

            // ---- 2. 先渲染 policy.txt：EncService 启动后会轮询这个文件 ----
            var policy = _renderPolicy("激活保护");
            result.Policy = policy;

            if (policy.State == PolicyApplyState.Error)
            {
                result.PolicyRefreshFailed = true;

                return FailLocked(
                    result,
                    actor,
                    callerDescription,
                    "策略渲染失败：" + policy.Message +
                    "。为避免把缺失/过期的策略当作已下发，本次没有安装/加载驱动，也没有启动 EncService" +
                    (wasArmed ? "；此前已激活的保护不受影响（盒子仍解锁）。" : "，保护未激活。"),
                    "保护激活",
                    wasArmed);
            }

            // ---- 3. 安装驱动（SCM 里没有时才创建服务；已安装则补写实例定义） ----
            var install = _driver.EnsureInstalled(driverPath);
            WriteAudit(
                AuditCategory.Device,
                "驱动安装",
                actor,
                driverPath,
                install.Success ? (install.AlreadyDone ? "已存在" : "成功") : "失败",
                $"{install.Message}；调用者={callerDescription}");

            if (!install.Success)
            {
                return FailLocked(result, actor, callerDescription, install.Message, "保护激活", wasArmed);
            }

            // ---- 4. 加载驱动（FilterLoad + SCM RUNNING 轮询） ----
            var load = _driver.EnsureLoaded();
            WriteAudit(
                AuditCategory.Device,
                "驱动加载",
                actor,
                ProductInfo.DriverServiceName,
                load.Success ? (load.AlreadyDone ? "已加载" : "成功") : "失败",
                $"{load.Message}；调用者={callerDescription}");

            if (!load.Success)
            {
                return FailLocked(
                    result,
                    actor,
                    callerDescription,
                    load.Message + "；驱动未加载 → 盒子未解锁（fail closed）。",
                    "保护激活",
                    wasArmed);
            }

            // ---- 5. 启动密钥服务（盒子解锁的开关） ----
            var start = _keyService.EnsureRunning(keyExePath);
            WriteAudit(
                AuditCategory.Device,
                "密钥服务启动",
                actor,
                keyExePath,
                start.Success ? (start.Reused ? "复用" : "成功") : "失败",
                $"{start.Message}；调用者={callerDescription}");

            if (!start.Success)
            {
                return FailLocked(
                    result,
                    actor,
                    callerDescription,
                    start.Message + "；驱动已加载但密钥服务不在 → 盒子仍处于 fail closed 锁定状态，保护未激活。",
                    "保护激活",
                    wasArmed);
            }

            // ---- 6. 服务已起来，再渲染一次让 PolicyView 的 Written/WrittenNoKeyService 反映现实 ----
            var refreshed = _renderPolicy("激活保护（密钥服务启动后刷新状态）");
            result.Policy = refreshed;

            string policyNote;

            if (!_config.ManagePolicyFile)
            {
                policyNote = "policy.txt 托管已关闭（ManagePolicyFile=false），本次未重新渲染策略文件，EncService 读取现有文件";
            }
            else if (refreshed.State == PolicyApplyState.Error)
            {
                result.PolicyRefreshFailed = true;
                policyNote = "策略状态刷新失败（文件可能仍是上一版）：" + refreshed.Message;
            }
            else
            {
                policyNote =
                    $"policy.txt 已渲染 {refreshed.Roots.Count} 个根目录、{refreshed.TrustedImages.Count} 个可信镜像" +
                    $"（本地版本 {refreshed.LocalVersion}，状态 {refreshed.State}）";

                if (refreshed.Roots.Count == 0)
                {
                    policyNote += "；注意：当前没有保护根目录（盒子未开启），没有可解锁的盒内文件";
                }
            }

            _armed = true;
            _ownsKeyService = !start.Reused;
            _keyServiceProcessId = start.ProcessId;
            _lastActionFailed = false;

            var parts = new List<string>
            {
                load.AlreadyDone
                    ? $"驱动 {ProductInfo.DriverServiceName} 已处于加载状态"
                    : $"驱动 {ProductInfo.DriverServiceName} 已加载",
                start.Reused
                    ? $"EncService 复用已有进程（PID {start.ProcessId}，非本 Agent 启动）"
                    : $"EncService 已启动（PID {start.ProcessId}）",
                policyNote,
                _config.LockBoxOnClientExit
                    ? $"盒子已解锁；客户端退出/最后一个 UI 连接断开 {AutoLockGraceSeconds} 秒后自动停止 EncService 锁盒（驱动保持加载）"
                    : "盒子已解锁；LockBoxOnClientExit=false，客户端退出后不会自动锁盒（需要显式停用或外部脚本）",
            };

            result.Success = true;
            result.KeyServiceProcessId = start.ProcessId;
            result.Message = string.Join("；", parts);
            _lastMessage = result.Message;

            WriteAudit(
                AuditCategory.Device,
                "保护激活",
                actor,
                driverPath,
                "成功",
                $"{result.Message}；调用者={callerDescription}");

            _log.Info("保护已激活：" + result.Message);
            return result;
        }
    }

    /// <summary>
    /// 停用保护：停止 EncService（盒子锁上）。驱动**不卸载**——锁盒期间仍要拦截
    /// 盒内明文写入。外部启动的 EncService 也会被停止（否则盒子没锁上），
    /// Message 会如实说明是外部进程。
    /// </summary>
    public ProtectionActionResult Deactivate(string actor, string callerDescription, string reason)
    {
        lock (_gate)
        {
            var result = new ProtectionActionResult();
            var ownedBefore = _ownsKeyService;

            // ---- 1. 停止密钥服务 ----
            var stop = _keyService.Stop();
            WriteAudit(
                AuditCategory.Device,
                "密钥服务停止",
                actor,
                ProductInfo.KeyServiceProcessName,
                stop.Success ? (stop.WasRunning ? "成功" : "未运行") : "失败",
                $"{stop.Message}；外部启动={!ownedBefore}；原因={reason}；调用者={callerDescription}");

            // ---- 2. 驱动状态只读探测：不卸载，消息里要如实写清 ----
            var driver = _driver.QueryState();

            if (!stop.Success)
            {
                return FailLocked(
                    result,
                    actor,
                    callerDescription,
                    stop.Message,
                    "保护停用");
            }

            _armed = false;
            _ownsKeyService = false;
            _keyServiceProcessId = 0;
            _lastActionFailed = false;

            // ---- 3. 刷新策略视图：状态从 Written 变成 WrittenNoKeyService（服务已停） ----
            var refreshed = _renderPolicy("停用保护");
            result.Policy = refreshed;

            var driverNote = !driver.Installed
                ? $"驱动 {ProductInfo.DriverServiceName} 未安装（本就没有可拦截的盒内写入）"
                : driver.Running
                    ? $"驱动 {ProductInfo.DriverServiceName} 保持加载（SCM RUNNING），锁盒期间仍会拦截并拒绝盒内明文写入"
                    : $"驱动 {ProductInfo.DriverServiceName} 当前未加载（{driver.StateText}），未做安装/加载";

            var parts = new List<string>
            {
                stop.WasRunning
                    ? (ownedBefore
                        ? $"EncService 已停止（PID {string.Join(", ", stop.ProcessIds)}），盒子进入 fail closed 锁定状态"
                        : $"已停止不是本 Agent 启动的 EncService（PID {string.Join(", ", stop.ProcessIds)}）以确保盒子锁定")
                    : "EncService 未运行（幂等：盒子本已处于 fail closed 锁定状态）",
                driverNote,
            };

            if (refreshed.State == PolicyApplyState.Error)
            {
                result.PolicyRefreshFailed = true;
                parts.Add("策略状态刷新失败（不影响盒子已锁定）：" + refreshed.Message);
            }

            if (!string.IsNullOrWhiteSpace(reason))
            {
                parts.Add("原因：" + reason);
            }

            result.Success = true;
            result.Message = string.Join("；", parts);
            _lastMessage = result.Message;

            WriteAudit(
                AuditCategory.Device,
                "保护停用",
                actor,
                ProductInfo.KeyServiceProcessName,
                "成功",
                $"{result.Message}；调用者={callerDescription}");

            _log.Info("保护已停用：" + result.Message);
            return result;
        }
    }

    /// <summary>
    /// 给 UI 快照用的一句话状态：Armed 取"实际探测结果"（驱动运行 + 密钥服务运行 =
    /// 盒子解锁），而不是只看内存标记——外部脚本/dev-filter 也可能把保护就绪，
    /// UI 必须看到真实状态；Message 说明是谁在管理、本 Agent 是否激活过、缺什么。
    /// </summary>
    public (bool Armed, string Message) Describe(DeviceStatus device)
    {
        bool armedInstance;
        bool lastFailed;
        string lastMessage;

        // 只做短锁拷贝：快照每秒都可能被拉，不能被正在进行的激活（最长约 5 秒）卡住。
        lock (_gate)
        {
            armedInstance = _armed;
            lastFailed = _lastActionFailed;
            lastMessage = _lastMessage;
        }

        var actual = device.DriverRunning && device.KeyServiceRunning;
        var driverText = device.DriverInstalled
            ? $"驱动 {DeviceStateText(device)}"
            : $"驱动 {ProductInfo.DriverServiceName} 未安装";
        var keyText = device.KeyServiceRunning
            ? $"EncService 运行中（PID {device.KeyServiceProcessId}）"
            : "EncService 未运行";

        string message;

        if (!_config.ManageProtection)
        {
            message = actual
                ? $"保护生命周期由外部脚本管理（ManageProtection=false）：{driverText}；{keyText} → 盒子已解锁。Agent 不会自动启停密钥服务。"
                : $"保护生命周期由外部脚本管理（ManageProtection=false）：{driverText}；{keyText} → 盒子未解锁。" +
                  "请用 tools\\dev-filter.ps1（验收 VM 内）或外部脚本安装/加载驱动并启动 EncService。";
        }
        else if (actual && armedInstance)
        {
            message = $"保护已激活：{driverText}；{keyText} → 盒子已解锁。" +
                      (_config.LockBoxOnClientExit
                          ? $"最后一个客户端连接断开 {AutoLockGraceSeconds} 秒后自动锁盒。"
                          : "LockBoxOnClientExit=false：客户端退出后盒子保持解锁。");
        }
        else if (actual)
        {
            message =
                $"检测到保护已就绪但激活不是本 Agent 完成的：{driverText}；{keyText} → 盒子已解锁。" +
                (_config.LockBoxOnClientExit
                    ? $"客户端退出/Agent 停止时 Agent 仍会停止 EncService 锁盒（{AutoLockGraceSeconds} 秒宽限）。"
                    : "LockBoxOnClientExit=false：客户端退出后盒子保持解锁。");
        }
        else if (armedInstance)
        {
            message =
                $"保护状态异常：本 Agent 曾激活保护，但当前 {driverText}；{keyText} → 盒子处于 fail closed 锁定状态" +
                "（驱动/密钥服务被外部停止或重启）。请重新激活。";
        }
        else
        {
            message = $"保护未激活：{driverText}；{keyText}。客户端登录/启动后调用 ActivateProtection " +
                      "可安装并加载驱动、启动 EncService（需管理员/SYSTEM 权限）。";

            if (!device.DriverInstalled)
            {
                message += " 注意：主机或未部署驱动的机器上激活会明确失败——驱动只在验收 VM 内安装/加载（开发主机只构建）。";
            }

            if (lastFailed && !string.IsNullOrWhiteSpace(lastMessage))
            {
                message += " 上次操作失败：" + ShortenForSnapshot(lastMessage);
            }
        }

        return (actual, message);
    }

    /// <summary>
    /// 快照里的"上次失败原因"截断：定位类错误的检查路径列表很长（十几条），
    /// 不适合反复出现在 UI 状态栏；完整原因始终在动作回复的 Message 与 agent.log 里。
    /// </summary>
    private static string ShortenForSnapshot(string text)
    {
        const int maxLength = 240;

        return text.Length <= maxLength ? text : text[..maxLength] + "…（完整原因见 Agent 日志）";
    }

    /// <summary>驱动状态文本：优先用 SCM 的 RUNNING/STOPPED，再补"已安装/未安装"。</summary>
    private static string DeviceStateText(DeviceStatus device)
    {
        var state = string.IsNullOrWhiteSpace(device.DriverStateText) ? "未知状态" : device.DriverStateText;

        return $"{ProductInfo.DriverServiceName} {state}";
    }

    /// <summary>记录失败：统一写"动作失败"审计、更新给 UI 的 LastMessage，并返回结果。</summary>
    /// <param name="priorStateArmed">失败前保护是否已处于激活状态（激活途中失败时用于如实说明盒子仍解锁）。</param>
    private ProtectionActionResult FailLocked(
        ProtectionActionResult result,
        string actor,
        string callerDescription,
        string message,
        string action,
        bool priorStateArmed = false)
    {
        if (priorStateArmed)
        {
            message += "（注意：此前保护已处于激活状态，本次失败没有改变它——盒子仍解锁、EncService 仍在运行。）";
        }

        result.Success = false;
        result.Message = message;
        _lastActionFailed = true;
        _lastMessage = message;

        WriteAudit(
            AuditCategory.Device,
            action,
            actor,
            result.DriverSysPath.Length > 0 ? result.DriverSysPath : "保护生命周期",
            "失败",
            $"{message}；调用者={callerDescription}");

        _log.Warn($"{action}失败：{message}");
        return result;
    }

    /// <summary>审计出口：委托本身可能抛（磁盘满等），保护动作不能因此半途而废，记录日志后继续。</summary>
    private void WriteAudit(AuditCategory category, string action, string actor, string target, string result, string detail)
    {
        try
        {
            _audit(category, action, actor, target, result, detail);
        }
        catch (Exception exception)
        {
            _log.Warn($"保护生命周期审计写入失败（{action}）：{exception.Message}");
        }
    }
}
