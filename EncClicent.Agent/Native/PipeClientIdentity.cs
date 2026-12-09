using System.Diagnostics;
using System.IO.Pipes;
using EncClicent.Agent.Native;

namespace EncClicent.Agent.Native;

/// <summary>
/// 一条命名管道连接的调用者身份。Doc 12.3 要求“UI 不提权、Agent 是 SYSTEM”，
/// 所以 Agent 不能相信 UI 自称的角色：每次连接都用 GetNamedPipeClientProcessId
/// 找到对端进程，再用它的 Windows 令牌判断是不是管理员。
///
/// 注意：这里判断的是“对端进程的令牌是否有启用的 Administrators 组”，
/// 也就是 UAC 提升过的管理员；过滤令牌（非提升）会得到 false，符合预期。
/// </summary>
internal sealed class PipeClientIdentity
{
    public int ProcessId { get; init; }

    public string ProcessName { get; init; } = "";

    public bool IsAdministrator { get; init; }

    /// <summary>可读描述，用于日志与审计的 Actor 字段。</summary>
    public string Describe()
    {
        var process = ProcessId > 0
            ? $"PID {ProcessId}" + (string.IsNullOrWhiteSpace(ProcessName) ? "" : $"（{ProcessName}）")
            : "未知进程";

        return $"{process}{(IsAdministrator ? "，管理员令牌" : "，非管理员令牌")}";
    }

    /// <summary>从未关闭的服务端管道句柄解析对端身份；任何失败都退化为“未知、非管理员”，绝不抛异常中断连接。</summary>
    public static PipeClientIdentity FromPipe(NamedPipeServerStream pipe)
    {
        uint processId = 0;

        try
        {
            if (!NativeMethods.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out processId))
            {
                processId = 0;
            }
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException)
        {
            processId = 0;
        }

        var processName = "";

        if (processId > 0)
        {
            try
            {
                using var process = Process.GetProcessById((int)processId);
                processName = process.ProcessName;
            }
            catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                processName = "";
            }
        }

        var isAdministrator = NativeMethods.IsProcessTokenInAdministrators((int)processId);

        return new PipeClientIdentity
        {
            ProcessId = (int)processId,
            ProcessName = processName,
            IsAdministrator = isAdministrator,
        };
    }
}
