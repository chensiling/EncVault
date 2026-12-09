using System.Text.Json;
using System.Text.Json.Serialization;

namespace EncClicent.Contracts.Ipc;

/// <summary>
/// UI → Agent 的命令集合。名字是稳定的字符串协议（JSON 枚举），新增命令只
/// 追加不删改；老 UI 连新 Agent 时，未知命令由 Agent 返回错误而不是断连。
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<AgentCommand>))]
public enum AgentCommand
{
    /// <summary>连通性/版本探测。</summary>
    Ping,

    /// <summary>本地登录，建立会话。</summary>
    Login,

    /// <summary>注销会话。</summary>
    Logout,

    /// <summary>获取界面所需的完整快照。</summary>
    GetSnapshot,

    /// <summary>查询审计事件并校验哈希链。</summary>
    QueryAudit,

    /// <summary>按镜像路径创建应用准入申请（进入上传/验证/审批流水线）。</summary>
    CreateApproval,

    /// <summary>对待审批申请做允许/拒绝决定。</summary>
    DecideApproval,

    /// <summary>申请人撤销一条仍在进行中的审批申请。</summary>
    CancelApproval,

    /// <summary>直接添加一个已授权应用（管理员操作，跳过在线验证）。</summary>
    AddManagedApp,

    /// <summary>移除一条已授权应用。</summary>
    RemoveManagedApp,

    /// <summary>设置保护根目录并重新渲染 policy.txt。</summary>
    SetBoxRoots,


    /// <summary>修改租户/服务端/离线 TTL 等偏好。</summary>
    SetPreferences,

    /// <summary>立即重新渲染并下发策略文件。</summary>
    RefreshPolicy,

    /// <summary>
    /// 激活保护：确保驱动已安装并加载、启动密钥服务（盒子解锁），策略照常经
    /// EncService 推给驱动。客户端启动/登录成功时调用。
    /// </summary>
    ActivateProtection,

    /// <summary>
    /// 停用保护：停止密钥服务（盒子锁定，加密文件全部 fail closed）；驱动保留
    /// 加载，锁盒期间仍会拒绝盒内新明文写入。客户端退出/注销时调用。
    /// </summary>
    DeactivateProtection,

    /// <summary>
    /// 申请脱密：由 Agent 以本地管理员身份调用 EncService --approve-export，
    /// 返回绑定源哈希/目标/操作人/设备/过期时间的一次性 token。
    /// </summary>
    CreateDecryptRequest,

    /// <summary>
    /// 使用已签发的一次性 token 执行脱密导出；token 被 EncService 消耗。
    /// </summary>
    ExecuteDecryptExport,

    /// <summary>
    /// 提交进程白名单申请：Agent 计算镜像 AppIdentity（SHA-256/签名者/版本）并落盘
    /// 待审批；服务端通道接入后由 Agent 上传，由管理员审批后签名下发。
    /// </summary>
    SubmitWhitelistRequest,


    /// <summary>读取本机登记的白名单申请及其进度（每个申请独立显示）。</summary>
    GetWhitelistRequests,

    /// <summary>读取真实服务端（EncVault.Server）的只读摘要。</summary>
    GetServerSummary,
    /// <summary>查询服务端解密申请状态。</summary>
    GetServerDecryptRequest,

    /// <summary>
    /// 测试模式：开始驱动 ETL 录制（wpr.exe + DrvEncVault.wprp）。
    /// 失败必须阻止登录；只有 --test 启动的客户端才会调用。
    /// </summary>
    BeginTestSession,

    /// <summary>
    /// 测试模式：停止 ETL，把 .etl 和全部日志写入包的 logsession-&lt;stamp&gt;，
    /// 客户端关闭时调用；Agent 退出/看门狗兜底也会调用一次（幂等）。
    /// </summary>
    EndTestSession,
}

/// <summary>UI → Agent 的请求封包。</summary>
public sealed class AgentEnvelope
{
    /// <summary>协议版本；Agent 不匹配时拒绝服务。</summary>
    public int ProtocolVersion { get; set; } = ProductInfo.PipeProtocolVersion;

    /// <summary>请求 ID，用于把回复和请求对上。</summary>
    public string RequestId { get; set; } = "";

    /// <summary>命令。</summary>
    public AgentCommand Command { get; set; }

    /// <summary>命令参数（强类型载荷的 JSON）。</summary>
    public JsonElement? Payload { get; set; }
}

/// <summary>Agent → UI 的回复封包。</summary>
public sealed class AgentReply
{
    /// <summary>协议版本。</summary>
    public int ProtocolVersion { get; set; } = ProductInfo.PipeProtocolVersion;

    /// <summary>对应请求的 ID。</summary>
    public string RequestId { get; set; } = "";

    /// <summary>命令是否成功。</summary>
    public bool Success { get; set; }

    /// <summary>失败时的可读原因（中文）。</summary>
    public string? Error { get; set; }

    /// <summary>失败时的机器可读代码：unauthorized / not_found / invalid_argument / agent_error / protocol_mismatch。</summary>
    public string? ErrorCode { get; set; }

    /// <summary>成功时的返回值（强类型载荷的 JSON）。</summary>
    public JsonElement? Payload { get; set; }
}

/// <summary>Agent 侧或客户端侧可恢复错误的统一异常。</summary>
public sealed class AgentException : Exception
{
    public AgentException(string message, string? code = null, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
    }

    /// <summary>机器可读错误代码。</summary>
    public string? Code { get; }
}
