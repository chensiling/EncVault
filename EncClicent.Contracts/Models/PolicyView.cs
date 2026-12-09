namespace EncClicent.Contracts.Models;

/// <summary>
/// 当前生效的盒子策略视图（Doc 12.6、Doc 13）。Agent 从自己的配置和
/// 应用准入列表渲染 policy.txt，再把渲染结果作为视图返回给 UI。
/// </summary>
public sealed class PolicyView
{
    /// <summary>保护根目录。</summary>
    public List<BoxRootView> Roots { get; set; } = new();

    /// <summary>下发给驱动的可信进程镜像列表。</summary>
    public List<TrustedImageView> TrustedImages { get; set; } = new();


    /// <summary>策略文件完整路径。</summary>
    public string PolicyFilePath { get; set; } = "";

    /// <summary>策略文件最后写入时间（UTC）。</summary>
    public DateTimeOffset? WrittenUtc { get; set; }

    /// <summary>下发状态。</summary>
    public PolicyApplyState State { get; set; } = PolicyApplyState.Unknown;

    /// <summary>状态说明，给 UI 直接显示。</summary>
    public string Message { get; set; } = "";

    /// <summary>本地策略版本号，每次成功渲染 +1（不是服务端 policy_version）。</summary>
    public long LocalVersion { get; set; }

    /// <summary>盒子是否开启（至少一个启用的根）。</summary>
    public bool PolicyActive => Roots.Exists(root => root.Enabled);
}

/// <summary>一个保护根目录。</summary>
public sealed class BoxRootView
{
    /// <summary>人类输入的 DOS 路径，例如 C:\testbox。</summary>
    public string DosPath { get; set; } = "";

    /// <summary>驱动比较用的 NT 设备路径，例如 \Device\HarddiskVolume3\testbox。</summary>
    public string DevicePath { get; set; } = "";

    /// <summary>是否启用。</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>目录当前是否存在。</summary>
    public bool Exists { get; set; }
}

/// <summary>下发给驱动的可信进程镜像。</summary>
public sealed class TrustedImageView
{
    /// <summary>DOS 路径（界面展示用）。</summary>
    public string DosPath { get; set; } = "";

    /// <summary>NT 设备路径（真正写进 policy.txt 的值）。</summary>
    public string DevicePath { get; set; } = "";

    /// <summary>应用名称。</summary>
    public string AppName { get; set; } = "";

    /// <summary>来源："默认应用" 或 "显式授权"。</summary>
    public string Source { get; set; } = "";
}
