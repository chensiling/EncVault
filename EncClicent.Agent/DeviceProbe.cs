using System.Diagnostics;
using System.Runtime.InteropServices;
using EncClicent.Agent.Native;
using EncClicent.Contracts;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>
/// 设备状态探测（Doc 12.11.2 第 1 条）。UI 每秒钟可能拉一次快照，而 SCM 查询、
/// 进程枚举虽然不慢，但没必要每次都做；这里缓存 1.2 秒，避免快照风暴。
///
/// 探测失败一律降级成“未安装/未运行”，不抛异常：设备状态只是展示，
/// 驱动或 EncService 不在是正常的开发机状态（UI 要能完整演示）。
/// </summary>
internal sealed class DeviceProbe
{
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromMilliseconds(1200);

    private readonly AgentLog _log;
    private readonly object _gate = new();
    private ProbedFacts? _cached;
    private DateTimeOffset _cachedAt;

    public DeviceProbe(AgentLog log)
    {
        _log = log;
    }

    /// <summary>按当前配置与调用者身份组装一份状态（缓存里只存设备事实，调用者相关字段每次重填）。</summary>
    public DeviceStatus Probe(
        AgentConfig config,
        string policyFilePath,
        string agentMode,
        string pipeName,
        bool callerIsAdministrator)
    {
        var facts = GetFacts(policyFilePath);

        return new DeviceStatus
        {
            DeviceId = config.DeviceId,
            DeviceName = string.IsNullOrWhiteSpace(config.DeviceName) ? Environment.MachineName : config.DeviceName,
            OsDescription = facts.OsDescription,
            AgentVersion = ProductInfo.Version,
            ProbedUtc = DateTimeOffset.UtcNow,
            DriverInstalled = facts.DriverInstalled,
            DriverRunning = facts.DriverRunning,
            DriverStateText = facts.DriverStateText,
            KeyServiceRunning = facts.KeyServiceRunning,
            KeyServiceProcessId = facts.KeyServiceProcessId,
            PolicyFilePresent = facts.PolicyFilePresent,
            PolicyFileTimeUtc = facts.PolicyFileTimeUtc,
            ServerReachable = config.ServerMode == ServerMode.Mock,
            ServerMode = config.ServerMode,
            ServerEndpoint = config.ServerMode == ServerMode.Remote ? config.ServerUrl : "",
            AgentMode = agentMode,
            CallerIsAdmin = callerIsAdministrator,
            DataDirectory = config.DataDirectory,
            PipeName = pipeName,
        };
    }

    /// <summary>密钥服务是否在运行（策略渲染用它决定 Written / WrittenNoKeyService）。</summary>
    public bool IsKeyServiceRunning(string policyFilePath) => GetFacts(policyFilePath).KeyServiceRunning;

    /// <summary>
    /// 丢掉缓存，强制下一次 Probe 重新查 SCM/进程。保护生命周期动作（激活/停用）
    /// 完成后必须调用它：否则紧接着的 BuildSnapshot 可能拿到动作前的 1.2 秒缓存，
    /// UI 会看到"刚激活却仍显示未运行"的假状态。
    /// </summary>
    public void Invalidate()
    {
        lock (_gate)
        {
            _cached = null;
        }
    }

    private ProbedFacts GetFacts(string policyFilePath)
    {
        lock (_gate)
        {
            var now = DateTimeOffset.UtcNow;

            if (_cached is not null && now - _cachedAt < CacheLifetime)
            {
                return _cached;
            }

            var facts = ProbeFacts(policyFilePath);
            _cached = facts;
            _cachedAt = now;
            return facts;
        }
    }

    private ProbedFacts ProbeFacts(string policyFilePath)
    {
        var facts = new ProbedFacts
        {
            OsDescription = RuntimeInformation.OSDescription,
        };

        try
        {
            // 与 DriverInstaller 共用同一份 SCM 语义：服务不存在 = 未安装，
            // 状态 RUNNING = minifilter 已加载（不再是"未知错误"）。
            var driver = WindowsServiceQuery.Query(ProductInfo.DriverServiceName);
            facts.DriverInstalled = driver.Installed;
            facts.DriverRunning = driver.Running;
            facts.DriverStateText = driver.StateText;
        }
        catch (Exception exception)
        {
            _log.Warn("查询驱动服务状态失败：" + exception.Message);
            facts.DriverStateText = "查询失败";
        }

        try
        {
            var processes = Process.GetProcessesByName(ProductInfo.KeyServiceProcessName);

            try
            {
                if (processes.Length > 0)
                {
                    facts.KeyServiceRunning = true;
                    facts.KeyServiceProcessId = processes[0].Id;
                }
            }
            finally
            {
                foreach (var process in processes)
                {
                    process.Dispose();
                }
            }
        }
        catch (Exception exception)
        {
            _log.Warn("枚举 EncService 进程失败：" + exception.Message);
        }

        try
        {
            var info = new FileInfo(policyFilePath);

            if (info.Exists)
            {
                facts.PolicyFilePresent = true;
                facts.PolicyFileTimeUtc = new DateTimeOffset(DateTime.SpecifyKind(info.LastWriteTimeUtc, DateTimeKind.Utc));
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            _log.Warn($"读取策略文件时间失败：{policyFilePath}（{exception.Message}）");
        }

        return facts;
    }

    private sealed class ProbedFacts
    {
        public bool DriverInstalled { get; set; }

        public bool DriverRunning { get; set; }

        public string DriverStateText { get; set; } = "";

        public bool KeyServiceRunning { get; set; }

        public int KeyServiceProcessId { get; set; }

        public bool PolicyFilePresent { get; set; }

        public DateTimeOffset? PolicyFileTimeUtc { get; set; }

        public string OsDescription { get; set; } = "";
    }
}
