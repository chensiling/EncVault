using System.Runtime.InteropServices;

namespace EncClicent.Agent.Native;

/// <summary>
/// Windows 服务宿主（advapi32 自实现）。为什么不用 ServiceBase：
/// System.ServiceProcess.ServiceController 是 NuGet 包，本项目硬约束是零第三方
/// 依赖，验收 VM 上只有 .NET Desktop Runtime。
///
/// 生命周期：StartServiceCtrlDispatcherW 阻塞主线程 → SCM 调用 ServiceMain →
/// RegisterServiceCtrlHandlerExW 注册停止/关机控制 → 建 AgentRuntime → 报告
/// RUNNING → 等停止事件 → 清理 → 报告 STOPPED。
/// </summary>
internal sealed class WindowsServiceHost
{
    /// <summary><see cref="Dispatch"/> 的返回值：当前进程不是由 SCM 启动的（可以回落控制台）。</summary>
    public const int NotStartedByScm = -2;

    private readonly string _serviceName;
    private readonly Func<AgentRuntime> _createRuntime;
    private readonly AgentLog _log;
    private readonly ManualResetEventSlim _stopEvent = new(initialState: false);
    private readonly object _statusGate = new();

    private NativeMethods.ServiceStatus _lastStatus;
    private IntPtr _statusHandle;
    private bool _statusReported;
    private NativeMethods.ServiceMainFunction? _serviceMain;
    private NativeMethods.ServiceControlHandlerEx? _controlHandler;

    public WindowsServiceHost(string serviceName, Func<AgentRuntime> createRuntime, AgentLog log)
    {
        _serviceName = serviceName;
        _createRuntime = createRuntime;
        _log = log;
    }

    /// <summary>
    /// 调用 StartServiceCtrlDispatcherW。返回 0 表示服务正常跑完并停止；
    /// <see cref="NotStartedByScm"/> 表示不是 SCM 启动（调用方应回落控制台）；
    /// 其他非 0 表示启动/派发失败。
    /// </summary>
    /// <param name="strict">true 时“不是 SCM 启动”也按错误处理（--service 的语义）。</param>
    public int Dispatch(bool strict)
    {
        _serviceMain = OnServiceMain;
        _controlHandler = OnControl;
        _stopEvent.Reset();

        var namePointer = Marshal.StringToHGlobalUni(_serviceName);
        var mainPointer = Marshal.GetFunctionPointerForDelegate(_serviceMain);
        var handlerPointer = IntPtr.Zero;

        // SERVICE_TABLE_ENTRY 结构是 { LPCWSTR lpServiceName; LPSERVICE_MAIN_FUNCTION lpServiceProc; }，
        // 64 位下 16 字节；这里手工铺两块，末尾用全零条目结束。
        var entrySize = IntPtr.Size * 2;
        var table = Marshal.AllocHGlobal(entrySize * 2);

        try
        {
            handlerPointer = Marshal.GetFunctionPointerForDelegate(_controlHandler);
            _ = handlerPointer; // 句柄在 RegisterServiceCtrlHandlerExW 时才用到，这里只保证委托存活。

            Marshal.WriteIntPtr(table, 0, namePointer);
            Marshal.WriteIntPtr(table, IntPtr.Size, mainPointer);
            Marshal.WriteIntPtr(table, entrySize, IntPtr.Zero);
            Marshal.WriteIntPtr(table, entrySize + IntPtr.Size, IntPtr.Zero);

            if (!NativeMethods.StartServiceCtrlDispatcherW(table))
            {
                var error = Marshal.GetLastWin32Error();

                if (error == NativeMethods.ErrorFailedServiceControllerConnect)
                {
                    if (strict)
                    {
                        const string message = "当前进程不是由 SCM 启动的，不能以 --service 方式运行；请用 --console，或先 --install 再 net start EncVaultAgent。";
                        Console.Error.WriteLine("错误：" + message);
                        _log.Error(message);
                        return 1;
                    }

                    return NotStartedByScm;
                }

                var failure = $"StartServiceCtrlDispatcherW 失败（Win32 {error}）：{new System.ComponentModel.Win32Exception(error).Message}";
                Console.Error.WriteLine("错误：" + failure);
                _log.Error(failure);
                return 1;
            }

            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(table);
            Marshal.FreeHGlobal(namePointer);
        }
    }

    private void OnServiceMain(int argumentCount, IntPtr argumentPointers)
    {
        _ = argumentCount;
        _ = argumentPointers;

        _statusHandle = NativeMethods.RegisterServiceCtrlHandlerExW(_serviceName, _controlHandler!, IntPtr.Zero);

        if (_statusHandle == IntPtr.Zero)
        {
            _log.Error($"RegisterServiceCtrlHandlerExW 失败（Win32 {Marshal.GetLastWin32Error()}），服务无法上报状态。");
            return;
        }

        AgentRuntime? runtime = null;

        try
        {
            ReportStatus(NativeMethods.ServiceStartPending, checkpoint: 1, waitHintMilliseconds: 30_000);
            _log.Info("Windows 服务正在启动：创建 AgentRuntime ...");

            runtime = _createRuntime();

            ReportStatus(NativeMethods.ServiceStartPending, checkpoint: 2, waitHintMilliseconds: 30_000);
            runtime.StartAsync(CancellationToken.None).GetAwaiter().GetResult();

            ReportStatus(NativeMethods.ServiceRunning, checkpoint: 0, waitHintMilliseconds: 0);
            _log.Info("Windows 服务已进入 RUNNING；等待 SCM 停止控制。");

            _stopEvent.Wait();

            ReportStatus(NativeMethods.ServiceStopPending, checkpoint: 3, waitHintMilliseconds: 30_000);
            _log.Info("Windows 服务收到停止控制，正在收尾 ...");

            runtime.StopAsync().GetAwaiter().GetResult();
            runtime.DisposeAsync().AsTask().GetAwaiter().GetResult();
            runtime = null;

            ReportStatus(NativeMethods.ServiceStopped, checkpoint: 0, waitHintMilliseconds: 0);
            _log.Info("Windows 服务已停止。");
        }
        catch (Exception exception)
        {
            _log.Error("Windows 服务运行失败", exception);

            try
            {
                runtime?.StopAsync().GetAwaiter().GetResult();
                runtime?.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            catch (Exception cleanupException)
            {
                _log.Error("服务失败后的清理也失败", cleanupException);
            }

            ReportStatus(
                NativeMethods.ServiceStopped,
                checkpoint: 0,
                waitHintMilliseconds: 0,
                win32ExitCode: NativeMethods.ErrorServiceSpecificError,
                serviceSpecificExitCode: 1);
        }
    }

    private uint OnControl(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        _ = eventType;
        _ = eventData;
        _ = context;

        switch (control)
        {
            case NativeMethods.ServiceControlStop:
            case NativeMethods.ServiceControlShutdown:
                // 控制回调必须快速返回：只上报 STOP_PENDING 并唤醒 ServiceMain，
                // 真正的清理（关管道、刷审计）在主线程做。
                ReportStatus(NativeMethods.ServiceStopPending, checkpoint: 1, waitHintMilliseconds: 30_000);
                _log.Info($"收到 SCM 控制 {control}，准备停止。");
                _stopEvent.Set();
                return 0;

            case NativeMethods.ServiceControlInterrogate:
                ReportLastStatus();
                return 0;

            default:
                return 120; // ERROR_CALL_NOT_IMPLEMENTED
        }
    }

    private void ReportStatus(
        uint state,
        uint checkpoint,
        uint waitHintMilliseconds,
        uint win32ExitCode = 0,
        uint serviceSpecificExitCode = 0)
    {
        lock (_statusGate)
        {
            if (_statusHandle == IntPtr.Zero)
            {
                return;
            }

            _lastStatus = new NativeMethods.ServiceStatus
            {
                ServiceType = NativeMethods.ServiceWin32OwnProcess,
                CurrentState = state,
                ControlsAccepted = state == NativeMethods.ServiceRunning
                    ? NativeMethods.ServiceAcceptStop | NativeMethods.ServiceAcceptShutdown
                    : 0u,
                Win32ExitCode = win32ExitCode,
                ServiceSpecificExitCode = serviceSpecificExitCode,
                CheckPoint = checkpoint,
                WaitHint = waitHintMilliseconds,
            };

            _statusReported = true;
            NativeMethods.SetServiceStatus(_statusHandle, ref _lastStatus);
        }
    }

    private void ReportLastStatus()
    {
        lock (_statusGate)
        {
            if (_statusHandle == IntPtr.Zero || !_statusReported)
            {
                return;
            }

            NativeMethods.SetServiceStatus(_statusHandle, ref _lastStatus);
        }
    }
}
