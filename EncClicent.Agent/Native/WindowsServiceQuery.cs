using System.Runtime.InteropServices;

namespace EncClicent.Agent.Native;

/// <summary>
/// 一次 SCM 服务状态查询的结果。设备状态展示（DeviceProbe）与保护生命周期
/// （DriverInstaller 判断"驱动是否已安装/已加载"）共用这一份事实，避免两处
/// 对 SCM 的语义理解漂移——例如把"服务不存在"当成"加载失败"报错。
/// </summary>
internal readonly struct WindowsServiceState
{
    /// <summary>SCM 中存在该服务。</summary>
    public bool Installed { get; init; }

    /// <summary>SERVICE_RUNNING（minifilter 的"已加载"就是这个状态）。</summary>
    public bool Running { get; init; }

    /// <summary>SERVICE_* 状态值；未安装时为 0。</summary>
    public uint CurrentState { get; init; }

    /// <summary>给 UI/日志直接显示的状态文本（中文 + 英文常量）。</summary>
    public string StateText { get; init; }

    /// <summary>查询失败时的 Win32 错误码；0 表示查询本身没有出错。</summary>
    public int Win32Error { get; init; }
}

/// <summary>
/// 只读的 SCM 查询辅助。刻意只申请最小权限（SC_MANAGER_CONNECT +
/// SERVICE_QUERY_STATUS）：这是普通用户也能做的探测，会频繁出现在每次快照里；
/// 创建/修改服务才需要管理员，那些动作在 <c>DriverInstaller</c> 里单独提权失败报错。
/// </summary>
internal static class WindowsServiceQuery
{
    /// <summary>查询服务状态。任何失败都翻译成状态文本，绝不抛异常（设备状态只是展示）。</summary>
    public static WindowsServiceState Query(string serviceName)
    {
        var scManager = NativeMethods.OpenSCManagerW(null, null, NativeMethods.ScManagerConnect);

        if (scManager == IntPtr.Zero)
        {
            var error = Marshal.GetLastWin32Error();

            return new WindowsServiceState
            {
                StateText = $"SCM 不可用（Win32 {error}）",
                Win32Error = error,
            };
        }

        try
        {
            var service = NativeMethods.OpenServiceW(scManager, serviceName, NativeMethods.ServiceQueryStatus);

            if (service == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();

                return new WindowsServiceState
                {
                    StateText = error == NativeMethods.ErrorServiceDoesNotExist
                        ? "未安装"
                        : $"查询失败（Win32 {error}）",
                    Win32Error = error,
                };
            }

            try
            {
                var status = default(NativeMethods.ServiceStatus);

                if (!NativeMethods.QueryServiceStatus(service, ref status))
                {
                    var error = Marshal.GetLastWin32Error();

                    return new WindowsServiceState
                    {
                        Installed = true,
                        StateText = $"查询失败（Win32 {error}）",
                        Win32Error = error,
                    };
                }

                return new WindowsServiceState
                {
                    Installed = true,
                    Running = status.CurrentState == NativeMethods.ServiceRunning,
                    CurrentState = status.CurrentState,
                    StateText = NativeMethods.DescribeState(status.CurrentState),
                };
            }
            finally
            {
                NativeMethods.CloseServiceHandle(service);
            }
        }
        finally
        {
            NativeMethods.CloseServiceHandle(scManager);
        }
    }
}
