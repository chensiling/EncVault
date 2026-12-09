namespace EncClicent.Contracts.Models;

/// <summary>
/// Agent 的本地配置（落在 agent.config.json）。这里只放"设备级、长期"的设置；
/// 会话和策略内容放 state 文件。盒子根目录由管理员在 UI 里配置，Agent 负责
/// 把它们和应用准入列表一起渲染成 EncService 读取的 policy.txt。
/// </summary>
public sealed class AgentConfig
{
    /// <summary>租户 ID（MVP 由本地登录填入）。</summary>
    public string TenantId { get; set; } = "dev-tenant";

    /// <summary>设备 ID；首次运行生成。</summary>
    public string DeviceId { get; set; } = "";

    /// <summary>计算机名（首次运行生成，用于界面展示）。</summary>
    public string DeviceName { get; set; } = "";

    /// <summary>服务端地址；为空表示使用本地模拟服务。</summary>
    public string ServerUrl { get; set; } = "";

    /// <summary>服务端 HTTPS 证书 DER SHA-256 pin（测试自签名时必填）。</summary>
    public string ServerCertPin { get; set; } = "";

    /// <summary>设备注册码（首次接入/重新注册时用；空表示跳过自动注册）。</summary>
    public string ServerEnrollCode { get; set; } = "";

    /// <summary>服务端模式下是否启动文件下发（--deliver）。</summary>
    public bool ServerDeliveryEnabled { get; set; } = true;

    /// <summary>开发模式：允许本地模拟决策、不校验服务端签名。</summary>
    public bool DevMode { get; set; } = true;

    /// <summary>离线可用 TTL（小时）。</summary>
    public int OfflineTtlHours { get; set; } = 24;

    /// <summary>保护根目录（人类输入的 DOS 路径）。</summary>
    public List<string> BoxRootDosPaths { get; set; } = new();


    /// <summary>是否由 Agent 维护 policy.txt（关闭后 UI 只读展示，不写文件）。</summary>
    public bool ManagePolicyFile { get; set; } = true;

    /// <summary>policy.txt 的完整路径；为空时用默认位置。</summary>
    public string PolicyFilePath { get; set; } = "";

    /// <summary>Agent 数据目录。</summary>
    public string DataDirectory { get; set; } = "";

    /// <summary>管道名。</summary>
    public string PipeName { get; set; } = ProductInfo.DefaultPipeName;

    /// <summary>本地策略版本号（每次成功渲染 +1）。</summary>
    public long LocalPolicyVersion { get; set; }

    /// <summary>上次策略成功渲染的时间（UTC）。</summary>
    public DateTimeOffset? LastPolicyPublishUtc { get; set; }

    /// <summary>界面显示的服务端形态。</summary>
    public ServerMode ServerMode { get; set; } = ServerMode.Mock;

    /// <summary>
    /// 是否由客户端管理保护生命周期：激活时确保驱动已安装/加载并启动 EncService，
    /// 客户端退出时停止 EncService（盒子锁死）。关闭后需要外部脚本管理。
    /// </summary>
    public bool ManageProtection { get; set; } = true;

    /// <summary>DrvEncVault.sys 路径；为空时自动在 Agent 目录/包 driver\ 下查找。</summary>
    public string DriverSysPath { get; set; } = "";

    /// <summary>EncService.exe 路径；为空时自动在 Agent 目录/包 driver\ 下查找。</summary>
    public string KeyServiceExePath { get; set; } = "";

    /// <summary>
    /// 启动 EncService 时是否加 --dev-key（Phase A 的测试 KEK，和测试语料一致）。
    /// 生产部署应改为 false（使用 DPAPI 保护的 KEK）。
    /// </summary>
    public bool KeyServiceUseDevKey { get; set; } = true;

    /// <summary>
    /// 客户端/最后一个 UI 连接退出后是否停止密钥服务把盒子锁上。
    /// 驱动保持加载（这样锁盒期间仍会拦截并拒绝盒内明文写入）。
    /// </summary>
    public bool LockBoxOnClientExit { get; set; } = true;
}
