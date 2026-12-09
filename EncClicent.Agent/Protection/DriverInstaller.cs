using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using EncClicent.Agent.Native;
using EncClicent.Contracts;
using Microsoft.Win32;

namespace EncClicent.Agent.Protection;

/// <summary>驱动安装/加载一步的结果。<see cref="AlreadyDone"/> 用来区分"本次做了"和"幂等跳过"。</summary>
internal sealed class DriverOperationResult
{
    public bool Success { get; init; }

    /// <summary>动作本来就是完成态（服务已安装 / 驱动已加载），没有重复执行。</summary>
    public bool AlreadyDone { get; init; }

    public string Message { get; init; } = "";
}

/// <summary>
/// DrvEncVault 最小过滤驱动的安装与加载。语义严格对齐 <c>tools\dev-filter.ps1</c>
/// 的 <c>install</c>/<c>load</c>（那是 VM 里唯一验证过的流程），只是改成进程内
/// P/Invoke：
///
///   安装（SCM 里没有 DrvEncVault 时）：
///     CreateServiceW(type=SERVICE_FILE_SYSTEM_DRIVER(2), start=SERVICE_DEMAND_START(3),
///                    error=SERVICE_ERROR_NORMAL(1), group="FSFilter Encryption",
///                    dependencies="FltMgr", binPath=&lt;DrvEncVault.sys&gt;)
///     再写实例定义（FltMgr 没有它就不会附着）：
///       HKLM\SYSTEM\CurrentControlSet\Services\DrvEncVault\Instances\DrvEncVault Instance
///           Altitude REG_SZ  "145000"        ← 与 DrvEncVault.inf 保持一致
///           Flags    REG_DWORD 0
///       HKLM\...\Instances  DefaultInstance REG_SZ "DrvEncVault Instance"
///
///   加载：fltlib!FilterLoad("DrvEncVault")，再轮询 SCM 到 RUNNING（FltMgr 附着
///         不是同步完成的，只看 FilterLoad 的返回值会误判）。
///
/// 为什么每一步都要判断"已存在/已加载"：激活是幂等的（UI 每次登录都可能调用），
/// 重复 CreateService 会拿 ERROR_SERVICE_EXISTS，重复 FilterLoad 会拿
/// "已经加载"类错误——这些都不是失败，静默当成错误会让 UI 每次登录都显示红字。
///
/// 绝不卸载驱动：停用保护只停 EncService（盒子 fail closed 锁定），驱动保持加载，
/// 锁盒期间仍会拦截并拒绝盒内明文写入。详见 ProtectionManager 的类注释。
/// </summary>
internal sealed class DriverInstaller
{
    /// <summary>实例名（dev-filter.ps1 的 $Instance）。</summary>
    public const string InstanceName = "DrvEncVault Instance";

    /// <summary>Altitude（dev-filter.ps1 的 $Altitude；与 DrvEncVault.inf 一致，生产需向微软申请）。</summary>
    public const string Altitude = "145000";

    private const string LoadOrderGroup = "FSFilter Encryption";
    private const string Dependencies = "FltMgr";
    private const string DisplayName = "DrvEncVault transparent file encryption minifilter";

    private static readonly string InstancesRegistryPath =
        $@"SYSTEM\CurrentControlSet\Services\{ProductInfo.DriverServiceName}\Instances";

    private readonly AgentLog _log;

    public DriverInstaller(AgentLog log)
    {
        _log = log;
    }

    /// <summary>当前 SCM 视图（未安装 / STOPPED / RUNNING）。</summary>
    public WindowsServiceState QueryState() => WindowsServiceQuery.Query(ProductInfo.DriverServiceName);

    /// <summary>
    /// 确保驱动服务已安装并写好实例定义（服务已存在时只补写实例定义，幂等）。
    /// 返回失败时不写任何"已成功"的假话，调用方必须把失败如实报告给 UI。
    /// </summary>
    public DriverOperationResult EnsureInstalled(string sysPath)
    {
        PackageLog.Section("driver-load.log", "保护激活：安装驱动服务");
        PackageLog.Write("driver-load.log", "驱动文件：" + sysPath);
        var state = QueryState();
        var created = false;

        if (!state.Installed)
        {
            var scManager = NativeMethods.OpenSCManagerW(null, null, NativeMethods.ScManagerAllAccess);

            if (scManager == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                PackageLog.Write("driver-load.log", "打开 SCM 失败：Win32 " + error);

                return new DriverOperationResult
                {
                    Success = false,
                    Message =
                        $"安装驱动服务需要管理员或 SYSTEM 权限：打开服务控制管理器失败" +
                        $"（Win32 {error}：{new Win32Exception(error).Message}）。" +
                        "请以管理员身份运行客户端/Agent（服务形态下是 SYSTEM），再重试激活。",
                };
            }

            try
            {
                var service = NativeMethods.CreateServiceW(
                    scManager,
                    ProductInfo.DriverServiceName,
                    DisplayName,
                    NativeMethods.ServiceAllAccess,
                    NativeMethods.ServiceFileSystemDriver,
                    NativeMethods.ServiceDemandStart,
                    NativeMethods.ServiceErrorNormal,
                    sysPath,
                    LoadOrderGroup,
                    IntPtr.Zero,
                    Dependencies,
                    serviceStartName: null,
                    password: null);

                if (service == IntPtr.Zero)
                {
                    var error = Marshal.GetLastWin32Error();

                    if (error != NativeMethods.ErrorServiceExists)
                    {
                        PackageLog.Write("driver-load.log", "CreateServiceW 失败：Win32 " + error);
                        return new DriverOperationResult
                        {
                            Success = false,
                            Message =
                                $"创建驱动服务 {ProductInfo.DriverServiceName} 失败" +
                                $"（Win32 {error}：{new Win32Exception(error).Message}）。" +
                                $"驱动路径：{sysPath}；需要管理员或 SYSTEM 权限。",
                        };
                    }

                    // 另一个进程刚好装好：继续补写实例定义，不视为失败。
                    _log.Info($"驱动服务 {ProductInfo.DriverServiceName} 在检查后被并发创建，按已安装处理。");
                }
                else
                {
                    NativeMethods.CloseServiceHandle(service);
                    created = true;
                    _log.Info(
                        $"已创建驱动服务 {ProductInfo.DriverServiceName}（type=filesys/start=demand/group={LoadOrderGroup}/depend={Dependencies}）" +
                        $"→ {sysPath}");
                }
            }
            finally
            {
                NativeMethods.CloseServiceHandle(scManager);
            }
        }

        var imageConfig = EnsureImagePath(sysPath, state.Running);
        if (!imageConfig.Success)
        {
            return imageConfig;
        }
        // 即使服务本来就是已安装状态也补写一次：上一次可能装到一半（服务建成、
        // 注册表没写成功），这里幂等修复，而不是让后续 FilterLoad 失败后无解。
        var registry = WriteInstanceDefinition();
        PackageLog.Write("driver-load.log", "实例注册表写入：" + (registry.Success ? "成功" : "失败：" + registry.Message));

        if (!registry.Success)
        {
            return new DriverOperationResult
            {
                Success = false,
                Message = registry.Message,
            };
        }

        PackageLog.Write("driver-load.log", created ? "驱动服务创建成功。" : "驱动服务已存在，本次未重复创建。");
        return new DriverOperationResult
        {
            Success = true,
            AlreadyDone = !created,
            Message = created
                ? $"驱动服务 {ProductInfo.DriverServiceName} 已安装（scope=filesys，demand start，depend=FltMgr）；{registry.Message}"
                : $"驱动服务 {ProductInfo.DriverServiceName} 已安装，本次未重复创建；{registry.Message}",
        };
    }

    /// <summary>
    /// 确保 FltMgr 已加载该过滤器。已加载（SCM RUNNING）时幂等成功；否则调用
    /// FilterLoad 并轮询 SCM 最多 3 秒确认真的 RUNNING——只看 FilterLoad 的
    /// 返回值不够：FltMgr 的附着是异步的，且"已加载"也可能以错误码返回。
    /// </summary>
    public DriverOperationResult EnsureLoaded()
    {
        PackageLog.Section("driver-load.log", "保护激活：加载 DrvEncVault 驱动");
        var state = QueryState();
        PackageLog.Write("driver-load.log",
            $"SCM 状态：installed={state.Installed} running={state.Running} state={state.StateText}；" +
            $"当前进程 elevated={NativeMethods.IsCurrentProcessElevated()}");

        if (!state.Installed)
        {
            PackageLog.Write("driver-load.log", "失败：驱动服务未安装。");
            return new DriverOperationResult
            {
                Success = false,
                Message =
                    $"驱动服务 {ProductInfo.DriverServiceName} 未安装，无法加载；" +
                    "应先完成安装（激活流程会先安装再加载）。",
            };
        }

        if (state.Running)
        {
            PackageLog.Write("driver-load.log", "驱动已加载，跳过 FilterLoad。");
            return new DriverOperationResult
            {
                Success = true,
                AlreadyDone = true,
                Message = $"驱动 {ProductInfo.DriverServiceName} 已处于加载状态（SCM RUNNING），无需重复加载。",
            };
        }

        var privilegeOk = NativeMethods.TryEnablePrivilege("SeLoadDriverPrivilege", out var privilegeError);
        PackageLog.Write("driver-load.log",
            privilegeOk
                ? "SeLoadDriverPrivilege 已启用。"
                : "启用 SeLoadDriverPrivilege 失败：" + privilegeError);

        var hresult = 0;
        DriverOperationResult? fallbackAttempt = null;

        if (privilegeOk)
        {
            hresult = NativeMethods.FilterLoad(ProductInfo.DriverServiceName);
            _log.Info($"FilterLoad({ProductInfo.DriverServiceName}) 返回 {NativeMethods.DescribeHResult(hresult)}");
            PackageLog.Write("driver-load.log", "FilterLoad 返回 " + NativeMethods.DescribeHResult(hresult));

            var deadline = Environment.TickCount64 + 3000;
            WindowsServiceState last = state;

            while (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(100);
                last = QueryState();

                if (last.Running)
                {
                    PackageLog.Write("driver-load.log", "FilterLoad 后 SCM RUNNING，驱动加载成功。");
                    return new DriverOperationResult
                    {
                        Success = true,
                        AlreadyDone = hresult != 0,
                        Message = $"驱动 {ProductInfo.DriverServiceName} 已加载（SCM RUNNING）。",
                    };
                }

                if (!last.Installed)
                {
                    break;
                }
            }

            PackageLog.Write("driver-load.log",
                $"FilterLoad 后未 RUNNING：last={last.StateText}；准备 fltmc 兜底。");
        }
        else
        {
            PackageLog.Write("driver-load.log", "跳过 FilterLoad（特权不可用），直接尝试 fltmc 兜底。");
        }

        // FilterLoad 走 fltlib 需要调用进程显式启用 SeLoadDriverPrivilege；个别环境
        // （令牌被策略裁剪、或 Agent 被非预期地以普通权限拉起）启用会失败。fltmc.exe
        // 是 Windows 自带的加载入口，会自行处理特权，用它作为兜底能把"驱动明明可用
        // 但 API 拿不到特权"的情况救回来；输出原样写进包内 driver-load.log。
        var fallbackOk = TryLoadWithFltmc(out var fallbackDetail);
        PackageLog.Write("driver-load.log", "fltmc 兜底：" + (fallbackOk ? "退出码 0" : "失败") + "；" + fallbackDetail);

        if (fallbackOk)
        {
            var fallbackDeadline = Environment.TickCount64 + 3000;
            WindowsServiceState last = QueryState();

            while (Environment.TickCount64 < fallbackDeadline)
            {
                last = QueryState();
                if (last.Running)
                {
                    PackageLog.Write("driver-load.log", "fltmc 兜底后 SCM RUNNING，驱动加载成功。");
                    return new DriverOperationResult
                    {
                        Success = true,
                        Message = $"驱动 {ProductInfo.DriverServiceName} 已通过 fltmc 兜底加载（SCM RUNNING）。",
                    };
                }

                Thread.Sleep(100);
            }

            fallbackAttempt = new DriverOperationResult
            {
                Success = false,
                Message = $"fltmc load 退出码 0，但 3 秒内 SCM 状态仍为 {last.StateText}。",
            };
        }
        else
        {
            fallbackAttempt = new DriverOperationResult
            {
                Success = false,
                Message = "fltmc 兜底失败：" + fallbackDetail,
            };
        }

        var logHint = PackageLog.Directory is { } packageLog
            ? $"诊断日志：{packageLog}\\driver-load.log"
            : "诊断日志：%ProgramData%\\EncVault\\client\\agent.log";

        if (!privilegeOk)
        {
            return new DriverOperationResult
            {
                Success = false,
                Message =
                    $"加载驱动失败：无法启用 SeLoadDriverPrivilege（{privilegeError}）。" +
                    "请确认 Agent 是以管理员身份运行（服务模式应为 SYSTEM）。" +
                    $"fltmc 兜底结果：{fallbackAttempt?.Message}；{logHint}",
            };
        }

        if (hresult != 0)
        {
            return new DriverOperationResult
            {
                Success = false,
                Message =
                    $"加载驱动失败：FilterLoad 返回 {NativeMethods.DescribeHResult(hresult)}。" +
                    $"{fallbackAttempt?.Message}。{LoadFailureHint(hresult)}；{logHint}",
            };
        }

        return new DriverOperationResult
        {
            Success = false,
            Message =
                "FilterLoad 已调用，但驱动没有进入 RUNNING：" +
                $"{fallbackAttempt?.Message}。FltMgr 可能没有找到实例定义（Altitude/Instances 注册表）或驱动没有附着。" +
                $"请在 VM 内用 tools\\dev-filter.ps1 status / fltmc filters 核对；{logHint}",
        };
    }

    /// <summary>
    /// fltmc 的重定向输出是控制台 OEM 代码页（中文 Windows 通常是 936），
    /// 直接按 UTF-8 解码会把中文变成乱码；这里显式按 OEM 代码页解码。
    /// </summary>
    private static Encoding GetConsoleEncoding()
    {
        try
        {
            var codePage = (int)NativeMethods.GetOEMCP();
            if (codePage > 0)
            {
                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                return Encoding.GetEncoding(codePage);
            }
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
        {
            // 取不到 OEM 代码页时退回 UTF-8（至少不会让程序失败）。
        }

        return Encoding.UTF8;
    }

    /// <summary>用 Windows 自带 fltmc.exe load 兜底；输出原样返回给日志/UI。</summary>
    private static bool TryLoadWithFltmc(out string detail)
    {
        detail = "";

        try
        {
            var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var fltmc = Path.Combine(systemDirectory, "fltmc.exe");

            if (!File.Exists(fltmc))
            {
                detail = "找不到 " + fltmc;
                return false;
            }

            var startInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = fltmc,
                Arguments = "load " + ProductInfo.DriverServiceName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = GetConsoleEncoding(),
                StandardErrorEncoding = GetConsoleEncoding(),
            };

            using var process = System.Diagnostics.Process.Start(startInfo);
            if (process is null)
            {
                detail = "Process.Start 返回 null";
                return false;
            }

            var stdout = process.StandardOutput.ReadToEnd();
            var stderr = process.StandardError.ReadToEnd();

            if (!process.WaitForExit(15000))
            {
                try
                {
                    process.Kill();
                }
                catch
                {
                    // 进程可能正好退出。
                }

                detail = "fltmc 超时（15 秒）";
                return false;
            }

            detail = $"exit={process.ExitCode} stdout={stdout.Trim()} stderr={stderr.Trim()}";
            return process.ExitCode == 0;
        }
        catch (Exception exception)
        {
            detail = exception.GetType().Name + "：" + exception.Message;
            return false;
        }
    }
    /// <summary>
    /// 修复/校准驱动服务的 binPath。VM 里换了新包之后，旧服务仍然指向已删除的
    /// 旧包路径，FltMgr 会返回 0x80070003（系统找不到指定的路径）——这不是签名
    /// 问题，只更新 ImagePath 就能恢复，不需要管理员先手工 sc delete。
    /// </summary>
    private DriverOperationResult EnsureImagePath(string sysPath, bool serviceRunning)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\" + ProductInfo.DriverServiceName,
                writable: false);
            var registered = key?.GetValue("ImagePath") as string;
            var normalized = NormalizeServiceImagePath(registered);
            var same = !string.IsNullOrWhiteSpace(normalized)
                       && string.Equals(Path.GetFullPath(normalized), Path.GetFullPath(sysPath), StringComparison.OrdinalIgnoreCase);
            var exists = !string.IsNullOrWhiteSpace(normalized) && File.Exists(normalized);

            PackageLog.Write("driver-load.log",
                $"驱动服务 ImagePath 检查：registered={registered ?? "(空)"}；期望={sysPath}；same={same}；exists={exists}");

            if (same && exists)
            {
                return new DriverOperationResult { Success = true, Message = "驱动服务路径正确。" };
            }

            if (serviceRunning)
            {
                // 正在运行的旧驱动不强行改配置；本次激活会走"已 RUNNING"分支。
                PackageLog.Write("driver-load.log", "驱动服务正在运行，跳过 ImagePath 修复。");
                return new DriverOperationResult { Success = true, Message = "驱动服务正在运行，保留现有配置。" };
            }

            var scManager = NativeMethods.OpenSCManagerW(null, null, NativeMethods.ScManagerAllAccess);
            if (scManager == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                return new DriverOperationResult
                {
                    Success = false,
                    Message = $"打开 SCM 修复驱动路径失败（Win32 {error}：{new Win32Exception(error).Message}）。" +
                              "请以管理员身份运行；或手工执行 sc delete DrvEncVault 后重试。",
                };
            }

            try
            {
                var service = NativeMethods.OpenServiceW(scManager, ProductInfo.DriverServiceName, NativeMethods.ServiceChangeConfig);
                if (service == IntPtr.Zero)
                {
                    var error = Marshal.GetLastWin32Error();
                    return new DriverOperationResult
                    {
                        Success = false,
                        Message = $"打开驱动服务修改配置失败（Win32 {error}：{new Win32Exception(error).Message}）。" +
                                  "请手工执行 sc delete DrvEncVault 后重试。",
                    };
                }

                try
                {
                    var changed = NativeMethods.ChangeServiceConfigW(
                        service,
                        NativeMethods.ServiceFileSystemDriver,
                        NativeMethods.ServiceDemandStart,
                        NativeMethods.ServiceErrorNormal,
                        sysPath,
                        LoadOrderGroup,
                        IntPtr.Zero,
                        Dependencies,
                        null,
                        null,
                        DisplayName);

                    if (!changed)
                    {
                        var error = Marshal.GetLastWin32Error();
                        PackageLog.Write("driver-load.log", $"ChangeServiceConfigW 失败：Win32 {error}");
                        return new DriverOperationResult
                        {
                            Success = false,
                            Message = $"修复驱动服务路径失败（Win32 {error}：{new Win32Exception(error).Message}）。" +
                                      $"旧 ImagePath={registered ?? "(空)"}。请管理员执行 sc delete DrvEncVault 后重试。",
                        };
                    }

                    PackageLog.Write("driver-load.log", "已把驱动服务 ImagePath 更新为当前包路径：" + sysPath);
                    return new DriverOperationResult { Success = true, Message = "已修复驱动服务路径。" };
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
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException)
        {
            return new DriverOperationResult
            {
                Success = false,
                Message = "检查/修复驱动服务路径失败：" + exception.Message +
                          "。请以管理员身份运行；必要时手工 sc delete DrvEncVault 后重试。",
            };
        }
    }

    private static string NormalizeServiceImagePath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "";
        }

        var path = value.Trim();

        if (path.StartsWith('"'))
        {
            var end = path.IndexOf('"', 1);
            if (end > 1)
            {
                path = path[1..end];
            }
        }

        if (path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            path = path[4..];
        }

        return path.Trim();
    }
    /// <summary>把实例定义写进注册表；失败给出能直接照做的中文原因。</summary>
    private (bool Success, string Message) WriteInstanceDefinition()
    {
        try
        {
            using var instances = Registry.LocalMachine.CreateSubKey(InstancesRegistryPath, writable: true);

            if (instances is null)
            {
                return (false, $"无法创建注册表键 HKEY_LOCAL_MACHINE\\{InstancesRegistryPath}（返回空句柄）。需要管理员或 SYSTEM 权限。");
            }

            using var instance = instances.CreateSubKey(InstanceName, writable: true);

            if (instance is null)
            {
                return (false, $"无法创建注册表键 HKEY_LOCAL_MACHINE\\{InstancesRegistryPath}\\{InstanceName}（返回空句柄）。需要管理员或 SYSTEM 权限。");
            }

            instance.SetValue("Altitude", Altitude, RegistryValueKind.String);
            instance.SetValue("Flags", 0, RegistryValueKind.DWord);
            instances.SetValue("DefaultInstance", InstanceName, RegistryValueKind.String);

            return (true, $"实例定义已写入（Altitude={Altitude}，Flags=0，DefaultInstance={InstanceName}）。");
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return (false,
                $"写入驱动实例注册表失败（HKEY_LOCAL_MACHINE\\{InstancesRegistryPath}）：" +
                $"{exception.GetType().Name}：{exception.Message}。安装/加载驱动需要管理员或 SYSTEM 权限。");
        }
    }

    /// <summary>失败提示：把最常见的两个 VM 现场问题直接写出来，省一轮排查。</summary>
    private static string LoadFailureHint(int hresult)
    {
        if ((hresult & unchecked((int)0xFFFF0000)) == unchecked((int)0x80070000))
        {
            var code = hresult & 0xFFFF;

            return code switch
            {
                5 => "需要管理员或 SYSTEM 权限（拒绝访问）。",
                577 => "驱动映像没有有效签名：VM 内确认已开启测试签名（bcdedit /set testsigning on）并重启。",
                1275 => "驱动被系统阻止加载（可能未开启测试签名或被安全策略拦截）。",
                _ => "请核对驱动构建、测试签名与实例注册表。",
            };
        }

        return "请核对驱动构建、测试签名与实例注册表。";
    }
}
