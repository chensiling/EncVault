namespace EncClicent.Agent;

/// <summary>
/// Agent 侧可读错误：消息直接面向用户/UI（中文），Code 对应 IPC 的
/// <c>ErrorCode</c>（unauthorized / not_found / invalid_argument /
/// protocol_error / protocol_mismatch / not_implemented / agent_error）。
/// 用专门的类型而不是裸 Exception，是为了让管道分发器能把“预期内的失败”
/// 和“内部 bug”分开记录，避免把参数错误写成 ERROR 日志。
/// </summary>
internal sealed class AgentException : Exception
{
    public AgentException(string message, string? code = null, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
    }

    /// <summary>机器可读错误代码。</summary>
    public string? Code { get; }
}
