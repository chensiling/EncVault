using System.Globalization;
using System.Text;
using EncClicent.Contracts;
using EncClicent.Contracts.Models;
using EncClicent.Contracts.Util;

namespace EncClicent.Agent;

/// <summary>
/// policy.txt 渲染与下发状态（Doc 12.6 / Doc 13 / EncService/EncPolicy.h）。
///
/// 文件格式（EncService 严格解析，未知指令会让整份策略加载失败）：
/// <code>
/// # 注释
/// root=\Device\HarddiskVolume3\testbox
/// trusted=\Device\HarddiskVolume3\...\Notepad.exe
/// </code>
/// 注意 two lists 必须一起写：只写 root 不写 trusted = 盒子开启但谁都不能读明文；
/// 只写 trusted 不写 root = 没有盒子（策略关闭）。所以失败时宁可整份不写，
/// 也不能写出一半策略——那会静默改变安全边界。
/// </summary>
internal sealed class PolicyService
{
    private readonly AgentConfig _config;
    private readonly Func<IReadOnlyList<TrustedImageCandidate>> _trustedProvider;
    private readonly AgentLog _log;
    private readonly DeviceProbe _probe;
    private readonly string _policyFilePath;
    private readonly Action _saveConfig;
    private readonly object _renderGate = new();

    public PolicyService(
        AgentConfig config,
        Func<IReadOnlyList<TrustedImageCandidate>> trustedProvider,
        AgentLog log,
        DeviceProbe probe,
        string policyFilePath,
        Action saveConfig)
    {
        _config = config;
        _trustedProvider = trustedProvider;
        _log = log;
        _probe = probe;
        _policyFilePath = policyFilePath;
        _saveConfig = saveConfig;
    }

    /// <summary>最近一次渲染结果。启动时会渲染一次，所以快照里永远有值。</summary>
    public PolicyView Current { get; private set; } = new();

    /// <summary>策略文件路径。</summary>
    public string PolicyFilePath => _policyFilePath;

    /// <summary>重新渲染并（按配置）写盘，返回给 UI 的视图。</summary>
    /// <param name="reason">渲染原因，写日志用（启动/设置根目录/审批决策/手动刷新）。</param>
    public PolicyView Render(string reason)
    {
        lock (_renderGate)
        {
            var view = new PolicyView
            {
                PolicyFilePath = _policyFilePath,
                LocalVersion = _config.LocalPolicyVersion,
            };

            var deviceRoots = new List<string>();
            string? rootError = null;

            foreach (var dosPath in _config.BoxRootDosPaths)
            {
                var normalized = PolicyPath.NormalizeDosPath(dosPath);

                if (!PolicyPath.TryToDevicePath(normalized, out var devicePath, out var error))
                {
                    rootError ??= $"保护根目录无法转换为 NT 设备路径：{normalized}（{error}）";
                    view.Roots.Add(new BoxRootView
                    {
                        DosPath = normalized,
                        DevicePath = "",
                        Enabled = true,
                        Exists = Directory.Exists(normalized),
                    });
                    continue;
                }

                deviceRoots.Add(devicePath);
                view.Roots.Add(new BoxRootView
                {
                    DosPath = normalized,
                    DevicePath = devicePath,
                    Enabled = true,
                    Exists = Directory.Exists(normalized),
                });
            }

            if (rootError is not null)
            {
                // 根目录转换失败：整份策略不落盘，保留上一版有效文件。
                view.State = PolicyApplyState.Error;
                view.Message = "策略未写入：" + rootError;
                view.WrittenUtc = TryReadWrittenUtc();
                Current = view;
                _log.Error($"策略渲染失败（{reason}）：{rootError}");
                return view;
            }

            var deviceTrusted = BuildTrustedViews(reason, view);

            if (!_config.ManagePolicyFile)
            {
                view.State = PolicyApplyState.Unknown;
                view.Message = "未启用 policy.txt 托管（ManagePolicyFile=false），本次只展示，不写文件。";
                view.WrittenUtc = TryReadWrittenUtc();
                Current = view;
                _log.Info($"策略渲染（{reason}）：未启用托管，跳过写文件；根目录 {deviceRoots.Count} 个、可信镜像 {deviceTrusted.Count} 个。");
                return view;
            }

            try
            {
                var content = BuildPolicyText(deviceRoots, deviceTrusted, reason);
                AtomicFile.WriteTextBom(_policyFilePath, content);

                _config.LocalPolicyVersion++;
                _config.LastPolicyPublishUtc = DateTimeOffset.UtcNow;
                _saveConfig();

                var keyServiceRunning = _probe.IsKeyServiceRunning(_policyFilePath);
                view.State = keyServiceRunning ? PolicyApplyState.Written : PolicyApplyState.WrittenNoKeyService;
                view.LocalVersion = _config.LocalPolicyVersion;
                view.WrittenUtc = TryReadWrittenUtc();
                view.Message = BuildMessage(deviceRoots.Count, deviceTrusted.Count, view, reason);
                Current = view;

                _log.Info($"策略已写入（{reason}）：{_policyFilePath}；{view.Message}");
                return view;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or AgentException)
            {
                view.State = PolicyApplyState.Error;
                view.Message = $"写入策略文件失败：{_policyFilePath}（{exception.Message}）";
                view.WrittenUtc = TryReadWrittenUtc();
                Current = view;
                _log.Error($"策略写入失败（{reason}）", exception);
                return view;
            }
        }
    }

    /// <summary>渲染进内存但不写盘（ManagePolicyFile=false 的只读展示也走 Render，这里保留给未来调试用）。</summary>
    public string BuildPolicyText(
        IReadOnlyList<string> deviceRoots,
        IReadOnlyList<TrustedImageView> trustedImages,
        string reason)
    {
        var builder = new StringBuilder(512);
        var timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

        builder.Append("# EncVault box policy - rendered by ")
            .Append(ProductInfo.AgentDisplayName)
            .Append(' ')
            .Append(ProductInfo.Version)
            .Append(" at ")
            .Append(timestamp)
            .Append(" (local time)\r\n");
        // policy.txt 的注释保持纯 ASCII：操作者常用 cmd/type 或旧编辑器查看，
        // 中文注释在非 UTF-8 终端会变成乱码。root=/trusted= 行本身保持原样。
        builder.Append("# Auto-generated by EncVault Agent; manual edits are overwritten on the next render.\r\n");
        builder.Append("# Format (EncService/EncPolicy.h): root=<protected directory> (recursive), trusted=<process image> (exact path).\r\n");
        builder.Append("# ")
            .Append(deviceRoots.Count)
            .Append(" root(s), ")
            .Append(trustedImages.Count)
            .Append(" trusted image(s); policy version ")
            .Append(_config.LocalPolicyVersion + 1)
            .Append(".\r\n");

        foreach (var root in deviceRoots)
        {
            builder.Append("root=").Append(root).Append("\r\n");
        }

        foreach (var image in trustedImages)
        {
            builder.Append("trusted=").Append(image.DevicePath).Append("\r\n");
        }


        return builder.ToString();
    }

    /// <summary>可信镜像：默认应用已安装的可执行文件 + 有效 ManagedApp，转设备路径、去重、跳过不存在文件。</summary>
    private List<TrustedImageView> BuildTrustedViews(string reason, PolicyView view)
    {
        var candidates = _trustedProvider();
        var views = new List<TrustedImageView>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var skipped = 0;

        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate.DosPath))
            {
                continue;
            }

            var normalized = PolicyPath.NormalizeDosPath(candidate.DosPath);

            if (!File.Exists(normalized))
            {
                skipped++;
                continue;
            }

            if (!PolicyPath.TryToDevicePath(normalized, out var devicePath, out var error))
            {
                skipped++;
                _log.Warn($"可信镜像无法转换为设备路径（已跳过）：{normalized}（{error}）");
                continue;
            }

            if (!seen.Add(devicePath))
            {
                continue;
            }

            views.Add(new TrustedImageView
            {
                DosPath = normalized,
                DevicePath = devicePath,
                AppName = candidate.AppName,
                Source = candidate.Source,
            });
        }

        if (skipped > 0)
        {
            _log.Info($"策略渲染（{reason}）：跳过 {skipped} 个不存在或无法转换的可信镜像。");
        }

        view.TrustedImages = views;
        return views;
    }

    private string BuildMessage(int rootCount, int trustedCount, PolicyView view, string reason)
    {
        var builder = new StringBuilder(200);
        builder.Append("已写入 ")
            .Append(rootCount)
            .Append(" 个根目录、")
            .Append(trustedCount)
            .Append(" 个可信镜像（本地策略版本 ")
            .Append(view.LocalVersion)
            .Append("）");

        builder.Append(view.State == PolicyApplyState.Written
            ? "；EncService 正在运行，预计 1 秒内把策略推送到驱动。"
            : "；EncService 未运行，策略将在该服务启动时读取。");

        if (!string.IsNullOrWhiteSpace(reason))
        {
            builder.Append(" 原因：").Append(reason).Append('。');
        }

        return builder.ToString();
    }

    private DateTimeOffset? TryReadWrittenUtc()
    {
        try
        {
            var info = new FileInfo(_policyFilePath);

            return info.Exists
                ? new DateTimeOffset(DateTime.SpecifyKind(info.LastWriteTimeUtc, DateTimeKind.Utc))
                : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
