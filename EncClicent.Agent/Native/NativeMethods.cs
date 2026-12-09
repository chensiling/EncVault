using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace EncClicent.Agent.Native;

/// <summary>
/// 所有非托管互操作声明集中在这里。只用 advapi32/kernel32 的既有 Win32 API，
/// 不引 System.ServiceProcess.ServiceController 或任何 NuGet 包：
/// Windows 服务宿主、SCM 查询、安装/卸载、管道客户端令牌校验都自己接。
/// </summary>
internal static class NativeMethods
{
    // ---- SCM 常量 ----

    public const uint ScManagerConnect = 0x0001;
    public const uint ScManagerCreateService = 0x0002;
    public const uint ScManagerAllAccess = 0xF003F;

    public const uint ServiceQueryStatus = 0x0004;
    public const uint ServiceStart = 0x0010;
    public const uint ServiceStop = 0x0020;
    public const uint ServiceChangeConfig = 0x0002;
    public const uint ServiceAllAccess = 0xF01FF;
    public const uint DeleteAccess = 0x10000;

    public const uint ServiceWin32OwnProcess = 0x00000010;
    public const uint ServiceFileSystemDriver = 0x00000002;
    public const uint ServiceBootStart = 0x00000000;
    public const uint ServiceSystemStart = 0x00000001;
    public const uint ServiceAutoStart = 0x00000002;
    public const uint ServiceDemandStart = 0x00000003;
    public const uint ServiceErrorNormal = 0x00000001;

    public const uint ServiceControlStop = 0x00000001;
    public const uint ServiceControlInterrogate = 0x00000004;
    public const uint ServiceControlShutdown = 0x00000005;
    public const uint ServiceAcceptStop = 0x00000001;
    public const uint ServiceAcceptShutdown = 0x00000004;

    public const uint ServiceStopped = 0x00000001;
    public const uint ServiceStartPending = 0x00000002;
    public const uint ServiceStopPending = 0x00000003;
    public const uint ServiceRunning = 0x00000004;
    public const uint ServiceContinuePending = 0x00000005;
    public const uint ServicePausePending = 0x00000006;
    public const uint ServicePaused = 0x00000007;

    public const int ErrorServiceDoesNotExist = 1060;
    public const int ErrorServiceExists = 1073;
    public const int ErrorFailedServiceControllerConnect = 1063;
    public const int ErrorServiceSpecificError = 1066;

    // ---- 进程/令牌常量 ----

    public const uint ProcessQueryLimitedInformation = 0x1000;
    public const uint TokenQuery = 0x0008;
    public const uint TokenAdjustPrivileges = 0x0020;
    public const uint SePrivilegeEnabled = 0x00000002;
    public const int TokenElevation = 20;
    public const int ErrorNotAllAssigned = 1300;

    [StructLayout(LayoutKind.Sequential)]
    public struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LuidAndAttributes
    {
        public Luid Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public LuidAndAttributes Privilege;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void ServiceMainFunction(int argumentCount, IntPtr argumentPointers);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate uint ServiceControlHandlerEx(uint control, uint eventType, IntPtr eventData, IntPtr context);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr OpenServiceW(IntPtr scManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateServiceW(
        IntPtr scManager,
        string serviceName,
        string displayName,
        uint desiredAccess,
        uint serviceType,
        uint startType,
        uint errorControl,
        string binaryPathName,
        string? loadOrderGroup,
        IntPtr tagId,
        string? dependencies,
        string? serviceStartName,
        string? password);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ChangeServiceConfigW(
        IntPtr service,
        uint serviceType,
        uint startType,
        uint errorControl,
        string? binaryPathName,
        string? loadOrderGroup,
        IntPtr tagId,
        string? dependencies,
        string? serviceStartName,
        string? password,
        string? displayName);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteService(IntPtr service);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool StartServiceW(IntPtr service, uint argumentCount, IntPtr argumentPointers);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ControlService(IntPtr service, uint control, ref ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryServiceStatus(IntPtr service, ref ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr RegisterServiceCtrlHandlerExW(
        string serviceName,
        ServiceControlHandlerEx handler,
        IntPtr context);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetServiceStatus(IntPtr statusHandle, ref ServiceStatus status);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool StartServiceCtrlDispatcherW(IntPtr serviceTable);

    [DllImport("kernel32.dll")]
    public static extern uint GetOEMCP();

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool LookupPrivilegeValueW(string? systemName, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool AdjustTokenPrivileges(
        IntPtr token,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivileges newState,
        int bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetTokenInformation(
        IntPtr token,
        int tokenInformationClass,
        out uint tokenInformation,
        int tokenInformationLength,
        out int returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CheckTokenMembership(
        IntPtr token,
        IntPtr sidToCheck,
        [MarshalAs(UnmanagedType.Bool)] out bool isMember);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    // ---- 过滤器管理（fltlib.dll）----

    /// <summary>
    /// fltlib!FilterLoad：按已注册的 minifilter 服务名（本项目是 DrvEncVault）
    /// 让 FltMgr 加载并附着过滤器。等价于 <c>fltmc load DrvEncVault</c>，但不需要
    /// 起进程/解析输出。返回 HRESULT：0 成功，失败时见 <see cref="DescribeHResult"/>。
    /// </summary>
    [DllImport("fltlib.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int FilterLoad(string filterName);

    /// <summary>fltlib!FilterUnload：等价于 <c>fltmc unload</c>。锁盒语义下 Agent 不调用它。</summary>
    [DllImport("fltlib.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int FilterUnload(string filterName);

    /// <summary>
    /// 把 HRESULT 翻译成中文可读原因。FilterLoad 失败时常见两种形态：
    /// HRESULT_FROM_WIN32（0x8007xxxx，如 5=拒绝访问、577=签名无效）与
    /// 直接是 NTSTATUS 位（0x8xxxxxxx）。前者能取到系统本地化消息，后者退化为十六进制。
    /// </summary>
    public static string DescribeHResult(int hresult)
    {
        if (hresult == 0)
        {
            return "0（成功）";
        }

        // HRESULT_FROM_WIN32：高 16 位是 0x8007，低 16 位是 Win32 错误码。
        if ((hresult & unchecked((int)0xFFFF0000)) == unchecked((int)0x80070000))
        {
            var code = hresult & 0xFFFF;
            return $"Win32 {code}：{new System.ComponentModel.Win32Exception(code).Message}";
        }

        var message = Marshal.GetExceptionForHR(hresult)?.Message;

        return string.IsNullOrWhiteSpace(message) || message == "External component has thrown an exception."
            ? $"HRESULT 0x{hresult:X8}"
            : $"HRESULT 0x{hresult:X8}：{message}";
    }

    /// <summary>服务状态码 → 中英对照文本，直接给 UI 显示。</summary>
    public static string DescribeState(uint state) => state switch
    {
        ServiceStopped => "STOPPED（已停止）",
        ServiceStartPending => "START_PENDING（正在启动）",
        ServiceStopPending => "STOP_PENDING（正在停止）",
        ServiceRunning => "RUNNING（运行中）",
        ServiceContinuePending => "CONTINUE_PENDING（正在恢复）",
        ServicePausePending => "PAUSE_PENDING（正在暂停）",
        ServicePaused => "PAUSED（已暂停）",
        _ => $"UNKNOWN（未知状态 {state}）",
    };

    /// <summary>
    /// 启用当前进程令牌里的一个特权（这里是 SeLoadDriverPrivilege）。
    /// FilterLoad 需要该特权；管理员令牌默认只"持有但禁用"，不启用就会拿到
    /// Win32 1314（客户端没有所需的特权）——这正是 VM 首次实测踩到的错误。
    /// </summary>
    public static bool TryEnablePrivilege(string privilegeName, out string error)
    {
        error = "";
        var token = IntPtr.Zero;

        if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out token))
        {
            error = $"OpenProcessToken 失败：Win32 {Marshal.GetLastWin32Error()}";
            return false;
        }

        try
        {
            if (!LookupPrivilegeValueW(null, privilegeName, out var luid))
            {
                error = $"LookupPrivilegeValue({privilegeName}) 失败：Win32 {Marshal.GetLastWin32Error()}";
                return false;
            }

            var privileges = new TokenPrivileges
            {
                PrivilegeCount = 1,
                Privilege = new LuidAndAttributes
                {
                    Luid = luid,
                    Attributes = SePrivilegeEnabled,
                },
            };

            if (!AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero))
            {
                error = $"AdjustTokenPrivileges({privilegeName}) 失败：Win32 {Marshal.GetLastWin32Error()}";
                return false;
            }

            var lastError = Marshal.GetLastWin32Error();
            if (lastError == ErrorNotAllAssigned)
            {
                error = $"当前进程令牌没有 {privilegeName} 特权（需要以管理员身份启动 Agent）。";
                return false;
            }

            return true;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    /// <summary>当前进程令牌是否已是提升（UAC 后）的管理员令牌；安装/卸载服务要求它。</summary>
    public static bool IsCurrentProcessElevated()    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out var token))
        {
            return false;
        }

        try
        {
            if (!GetTokenInformation(token, TokenElevation, out var elevated, sizeof(uint), out _))
            {
                return false;
            }

            return elevated != 0;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    /// <summary>
    /// 判断某个进程令牌是否处于 Administrators 组（启用状态）。
    /// 用 CheckTokenMembership 而不是 WindowsPrincipal.IsInRole：UAC 过滤后的
    /// 令牌里 Administrators 是 deny-only，CheckTokenMembership 会正确返回 false，
    /// 这正是“非提升进程不能算管理员”的语义。
    /// </summary>
    public static bool IsProcessTokenInAdministrators(int processId)
    {
        if (processId <= 0)
        {
            return false;
        }

        var process = OpenProcess(ProcessQueryLimitedInformation, inheritHandle: false, processId);

        if (process == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            return IsProcessHandleTokenInAdministrators(process);
        }
        finally
        {
            CloseHandle(process);
        }
    }

    /// <summary>判断当前进程令牌是否处于 Administrators 组。</summary>
    public static bool IsCurrentProcessTokenInAdministrators()
    {
        return IsProcessHandleTokenInAdministrators(GetCurrentProcess());
    }

    private static bool IsProcessHandleTokenInAdministrators(IntPtr process)
    {
        if (!OpenProcessToken(process, TokenQuery, out var token))
        {
            return false;
        }

        try
        {
            return IsTokenInAdministrators(token);
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private static bool IsTokenInAdministrators(IntPtr token)
    {
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var sidBytes = new byte[administrators.BinaryLength];
        administrators.GetBinaryForm(sidBytes, 0);

        var sid = Marshal.AllocHGlobal(sidBytes.Length);

        try
        {
            Marshal.Copy(sidBytes, 0, sid, sidBytes.Length);

            return CheckTokenMembership(token, sid, out var isMember) && isMember;
        }
        finally
        {
            Marshal.FreeHGlobal(sid);
        }
    }
}
