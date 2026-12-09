namespace EncClicent.Agent.Protection;

/// <summary>
/// 保护生命周期所需两个二进制的定位规则。为什么需要它：Agent 有两种部署形态——
/// 开发/主机上的普通构建输出（没有驱动），以及 VM 包（<c>&lt;包根&gt;\agent\EncClicent.Agent.exe</c>
/// + <c>&lt;包根&gt;\driver\DrvEncVault.sys</c> + <c>driver\EncService.exe</c>，见
/// <c>tools\pack-client-vm.ps1</c>）。把"到哪儿找"集中在一处，激活失败时的
/// 中文错误才能如实列出检查过的路径，而不是一句"找不到"。
///
/// 查找顺序（找到即用，绝不探测主机上无关的构建输出）：
///   1. 配置里显式给的路径（给了就必须存在，缺了直接报错，不静默回退——
///      否则运维以为在用某个特定构建，实际加载了另一个）；
///   2. 从 Agent 可执行文件目录开始逐级向上一层，每层找 <c>driver\&lt;文件名&gt;</c>；
///   3. 驱动额外回落 <c>%SystemRoot%\System32\drivers\DrvEncVault.sys</c>
///      （INF 安装/手工 install 后驱动落在这里）。
///
/// 刻意不搜索解决方案的 <c>x64\Debug</c> 构建输出：按 CLAUDE.md，驱动只在验收
/// VM 内安装/加载，主机只构建；自动搜到主机上的测试签名驱动会诱导误加载。
/// </summary>
internal static class ProtectionBinaryLocator
{
    /// <summary>驱动文件名（与 DrvEncVault.inf 的 ServiceBinary 一致）。</summary>
    public const string DriverFileName = "DrvEncVault.sys";

    /// <summary>密钥服务文件名（EncService.exe）。</summary>
    public const string KeyServiceFileName = "EncService.exe";

    /// <summary>VM 包里驱动/服务二进制所在的子目录名。</summary>
    private const string PackageDriverSubdirectory = "driver";

    /// <summary>在 <paramref name="agentDirectory"/> 及各级父目录的 driver\ 下找驱动；再回落 System32\drivers。</summary>
    public static string? FindDriver(string configuredPath, string agentDirectory, out string error)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            return ResolveConfigured(configuredPath, "DriverSysPath", out error);
        }

        var searched = new List<string>();
        var packagePath = FindInPackageLayout(agentDirectory, DriverFileName, searched);

        if (packagePath is not null)
        {
            error = "";
            return packagePath;
        }

        var packageSearchCount = searched.Count;

        // INF 安装或 dev-filter.ps1 install 之后，驱动落在 System32\drivers。
        var system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);

        if (!string.IsNullOrWhiteSpace(system32))
        {
            var installedPath = Path.Combine(system32, "drivers", DriverFileName);
            searched.Add(installedPath);

            if (File.Exists(installedPath))
            {
                error = "";
                return installedPath;
            }
        }

        error =
            $"找不到驱动文件 {DriverFileName}。已检查：配置 DriverSysPath（未设置）；" +
            $"Agent 目录向上的 driver\\ 子目录 {packageSearchCount} 处（{DescribeSearched(searched)}）。" +
            "驱动只能在验收 VM 内安装/加载（开发主机只构建、不加载驱动），主机上无法激活；" +
            "请把 VM 包里的 driver\\DrvEncVault.sys 放到 Agent 同级 driver\\ 目录，或在 agent.config.json 里配置 DriverSysPath。";
        return null;
    }

    /// <summary>在 <paramref name="agentDirectory"/> 及各级父目录的 driver\ 下找 EncService.exe。</summary>
    public static string? FindKeyService(string configuredPath, string agentDirectory, out string error)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            return ResolveConfigured(configuredPath, "KeyServiceExePath", out error);
        }

        var searched = new List<string>();
        var packagePath = FindInPackageLayout(agentDirectory, KeyServiceFileName, searched);

        if (packagePath is not null)
        {
            error = "";
            return packagePath;
        }

        error =
            $"找不到密钥服务 {KeyServiceFileName}。已检查：配置 KeyServiceExePath（未设置）；" +
            $"Agent 目录向上的 driver\\ 子目录 {searched.Count} 处（{DescribeSearched(searched)}）。" +
            "密钥服务不在就无法解锁盒子（驱动会 fail closed 拒绝加密文件）；" +
            "请把 VM 包里的 driver\\EncService.exe 放到 Agent 同级 driver\\ 目录，或在 agent.config.json 里配置 KeyServiceExePath。";
        return null;
    }

    /// <summary>
    /// 显式配置的路径：必须存在且不是 0 字节文件，否则直接报错。
    /// （路径含空格没有问题：注册表 ImagePath/SCM binPath 是单个路径字符串，
    /// 不像 dev-filter.ps1 走 sc.exe 命令行那样会被拆成参数。）
    /// </summary>
    private static string? ResolveConfigured(string configuredPath, string configName, out string error)
    {
        string fullPath;

        try
        {
            fullPath = Path.GetFullPath(configuredPath.Trim());
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            error = $"配置的 {configName} 不是合法路径：{configuredPath}（{exception.Message}）";
            return null;
        }

        if (!File.Exists(fullPath))
        {
            error =
                $"配置的 {configName} 指向的文件不存在：{fullPath}。" +
                "请修正 agent.config.json 里的路径，或清空该字段让 Agent 按 VM 包布局自动查找。";
            return null;
        }

        var info = new FileInfo(fullPath);

        if (info.Length == 0)
        {
            error = $"配置的 {configName} 是 0 字节文件（构建/拷贝不完整）：{fullPath}。请重新构建或拷贝后再激活。";
            return null;
        }

        error = "";
        return fullPath;
    }

    /// <summary>从 Agent 目录起逐级向上找 <c>&lt;dir&gt;\driver\&lt;fileName&gt;</c>，返回第一个真实存在的非空文件。</summary>
    private static string? FindInPackageLayout(string agentDirectory, string fileName, List<string> searched)
    {
        DirectoryInfo? directory;

        try
        {
            directory = new DirectoryInfo(agentDirectory);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        while (directory is not null)
        {
            var candidate = Path.Combine(directory.FullName, PackageDriverSubdirectory, fileName);
            searched.Add(candidate);

            if (File.Exists(candidate) && new FileInfo(candidate).Length > 0)
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        return null;
    }

    /// <summary>错误信息里最多列 4 条路径，避免把整条父目录链塞进 UI。</summary>
    private static string DescribeSearched(IReadOnlyList<string> searched)
    {
        const int maxShown = 4;
        var shown = searched.Take(maxShown).ToList();
        var text = string.Join("；", shown);

        if (searched.Count > maxShown)
        {
            text += $"；…共 {searched.Count} 处";
        }

        return text;
    }
}
