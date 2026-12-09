namespace EncClicent.Contracts;

/// <summary>
/// 产品级常量和命名约定（Doc 12）。所有跨进程字符串都在这里定义一次，
/// Agent 与 UI 引用同一份常量，避免管道名、协议版本、目录名各自硬编码后漂移。
/// </summary>
public static class ProductInfo
{
    /// <summary>产品显示名。</summary>
    public const string Name = "EncVault";

    /// <summary>客户端 UI 的显示名。</summary>
    public const string ClientDisplayName = "EncVault 客户端";

    /// <summary>Agent 显示名。</summary>
    public const string AgentDisplayName = "EncVault Agent";

    /// <summary>本版本号；UI 和 Agent 各自在 /version 与快照里回报。</summary>
    public const string Version = "0.1.0";

    /// <summary>UI 与 Agent 之间命名管道的名字（不含 \\.\pipe\ 前缀）。</summary>
    public const string DefaultPipeName = "EncVaultAgent-v1";

    /// <summary>管道协议版本。不兼容变更时 +1，双方在握手/封包时校验。</summary>
    public const int PipeProtocolVersion = 1;

    /// <summary>数据根目录名（位于 %ProgramData% 下）。</summary>
    public const string DataRootName = "EncVault";

    /// <summary>客户端数据子目录（Agent 配置、状态、审计）。</summary>
    public const string ClientDataSubdirectory = "client";

    /// <summary>策略文件名（EncService 读取的文件名）。</summary>
    public const string PolicyFileName = "policy.txt";

    /// <summary>Windows 服务名（Agent 注册到 SCM 时使用）。</summary>
    public const string AgentServiceName = "EncVaultAgent";

    /// <summary>驱动服务名（tools\dev-filter.ps1 install 注册的名字）。</summary>
    public const string DriverServiceName = "DrvEncVault";

    /// <summary>密钥服务进程名（不含 .exe）。</summary>
    public const string KeyServiceProcessName = "EncService";

    /// <summary>默认测试盒子根目录；Doc 12.11.1 约定的开发测试根。</summary>
    public const string DefaultTestBoxRoot = @"C:\testbox";

    /// <summary>管道单帧上限：足够的余量，同时拒绝一个坏掉的对端让内存无界增长。</summary>
    public const int MaxPipeFrameBytes = 16 * 1024 * 1024;
}
