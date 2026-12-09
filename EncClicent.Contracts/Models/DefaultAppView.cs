namespace EncClicent.Contracts.Models;

/// <summary>
/// 默认应用（Doc 12.5.5）：服务端预置并签名验证过的应用，客户端只读展示，
/// 不能本地编辑。真实部署时整份列表来自服务端策略快照；MVP 由本地模拟服务
/// 提供同样的形状，接入服务端时 UI 不需要改。
/// </summary>
public sealed class DefaultAppView
{
    /// <summary>服务端策略里的稳定 ID，例如 "windows-notepad"。</summary>
    public string Id { get; set; } = "";

    /// <summary>显示名称，例如 "记事本"。</summary>
    public string DisplayName { get; set; } = "";

    /// <summary>发布者/厂商。</summary>
    public string Publisher { get; set; } = "";

    /// <summary>产品说明，显示在详情里。</summary>
    public string Description { get; set; } = "";

    /// <summary>期望的签名者 Subject（服务端策略的一部分）。</summary>
    public string SignerSubject { get; set; } = "";

    /// <summary>最低允许版本；用于 "签名者 + 产品 + 最低版本" 的更新策略。</summary>
    public string MinVersion { get; set; } = "";

    /// <summary>策略模式：signer+product+min_version / sha256-pin / signer-only。</summary>
    public string PolicyMode { get; set; } = "signer+product+min_version";

    /// <summary>是否被管理员启用。</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>该应用实际会打开文件的镜像（主程序 + 辅助进程）。</summary>
    public List<DefaultAppExecutable> Executables { get; set; } = new();

    /// <summary>安装状态汇总。</summary>
    public AppInstallState InstallState { get; set; } = AppInstallState.Unknown;

    /// <summary>至少一个可执行文件存在。</summary>
    public bool IsInstalled => InstallState == AppInstallState.Installed;
}

/// <summary>默认应用的一个可执行镜像及其在本机上的实际状态。</summary>
public sealed class DefaultAppExecutable
{
    /// <summary>可执行文件 DOS 路径（解析后的实际路径）。</summary>
    public string Path { get; set; } = "";

    /// <summary>该路径在当前设备上是否存在。</summary>
    public bool Exists { get; set; }

    /// <summary>该镜像是主程序还是辅助进程（例如 WPS 的 wpscloudsvr.exe）。</summary>
    public string Role { get; set; } = "主程序";

    /// <summary>计算出的 SHA-256；文件不存在或不可读时为空。</summary>
    public string Sha256 { get; set; } = "";

    /// <summary>Authenticode 签名者 Subject。</summary>
    public string SignerSubject { get; set; } = "";

    /// <summary>文件版本。</summary>
    public string Version { get; set; } = "";

    /// <summary>文件不可读时的原因（权限、占用等）。</summary>
    public string? Error { get; set; }
}
