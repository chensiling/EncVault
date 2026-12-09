using System.ComponentModel;
using System.Runtime.InteropServices;
using EncClicent.Contracts;

namespace EncClicent.Agent.Native;

/// <summary>
/// Windows 服务的安装/卸载。仍然用 advapi32 直接调 SCM：
/// CreateService/ChangeServiceConfig/DeleteService，不依赖 sc.exe 或 NuGet 包。
/// 注册成自动启动的 own-process 服务，命令行是 "&lt;exe&gt;" --service。
/// </summary>
internal static class ServiceInstaller
{
    /// <summary>安装（或更新已存在）服务；返回进程退出码。</summary>
    public static int Install(string executablePath)
    {
        if (!EnsureElevated("安装 Windows 服务"))
        {
            return 1;
        }

        var binaryPath = $"\"{executablePath}\" --service";
        var scManager = NativeMethods.OpenSCManagerW(null, null, NativeMethods.ScManagerAllAccess);

        if (scManager == IntPtr.Zero)
        {
            Console.Error.WriteLine($"错误：打开 SCM 失败（Win32 {Marshal.GetLastWin32Error()}：{LastErrorText()}）。请确认以管理员身份运行。");
            return 1;
        }

        try
        {
            var service = NativeMethods.CreateServiceW(
                scManager,
                ProductInfo.AgentServiceName,
                ProductInfo.AgentDisplayName,
                NativeMethods.ServiceAllAccess,
                NativeMethods.ServiceWin32OwnProcess,
                NativeMethods.ServiceAutoStart,
                NativeMethods.ServiceErrorNormal,
                binaryPath,
                loadOrderGroup: null,
                tagId: IntPtr.Zero,
                dependencies: null,
                serviceStartName: null,
                password: null);

            if (service == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();

                if (error != NativeMethods.ErrorServiceExists)
                {
                    Console.Error.WriteLine($"错误：创建服务 {ProductInfo.AgentServiceName} 失败（Win32 {error}：{new Win32Exception(error).Message}）。");
                    return 1;
                }

                // 已存在：更新可执行路径，方便重复安装新构建产物。
                service = NativeMethods.OpenServiceW(scManager, ProductInfo.AgentServiceName, NativeMethods.ServiceChangeConfig);

                if (service == IntPtr.Zero)
                {
                    Console.Error.WriteLine($"错误：服务已存在但无法打开以更新（Win32 {Marshal.GetLastWin32Error()}）。");
                    return 1;
                }

                if (!NativeMethods.ChangeServiceConfigW(
                        service,
                        NativeMethods.ServiceWin32OwnProcess,
                        NativeMethods.ServiceAutoStart,
                        NativeMethods.ServiceErrorNormal,
                        binaryPath,
                        null,
                        IntPtr.Zero,
                        null,
                        null,
                        null,
                        ProductInfo.AgentDisplayName))
                {
                    var updateError = Marshal.GetLastWin32Error();
                    Console.Error.WriteLine($"错误：更新服务配置失败（Win32 {updateError}：{new Win32Exception(updateError).Message}）。");
                    return 1;
                }

                NativeMethods.CloseServiceHandle(service);
                Console.WriteLine($"服务 {ProductInfo.AgentServiceName} 已存在，已更新可执行路径：");
                Console.WriteLine($"  {binaryPath}");
                Console.WriteLine($"启动：net start {ProductInfo.AgentServiceName}");
                return 0;
            }

            NativeMethods.CloseServiceHandle(service);
            Console.WriteLine($"服务 {ProductInfo.AgentServiceName} 安装成功（自动启动）。");
            Console.WriteLine($"  ImagePath: {binaryPath}");
            Console.WriteLine($"启动：net start {ProductInfo.AgentServiceName}");
            Console.WriteLine($"数据目录：%ProgramData%\\EncVault\\client，策略文件：%ProgramData%\\EncVault\\policy.txt");
            return 0;
        }
        finally
        {
            NativeMethods.CloseServiceHandle(scManager);
        }
    }

    /// <summary>卸载服务；返回进程退出码。</summary>
    public static int Uninstall()
    {
        if (!EnsureElevated("卸载 Windows 服务"))
        {
            return 1;
        }

        var scManager = NativeMethods.OpenSCManagerW(null, null, NativeMethods.ScManagerAllAccess);

        if (scManager == IntPtr.Zero)
        {
            Console.Error.WriteLine($"错误：打开 SCM 失败（Win32 {Marshal.GetLastWin32Error()}：{LastErrorText()}）。");
            return 1;
        }

        try
        {
            var service = NativeMethods.OpenServiceW(
                scManager,
                ProductInfo.AgentServiceName,
                NativeMethods.DeleteAccess | NativeMethods.ServiceStop | NativeMethods.ServiceQueryStatus);

            if (service == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();

                if (error == NativeMethods.ErrorServiceDoesNotExist)
                {
                    Console.WriteLine($"服务 {ProductInfo.AgentServiceName} 未安装，无需卸载。");
                    return 0;
                }

                Console.Error.WriteLine($"错误：打开服务失败（Win32 {error}：{new Win32Exception(error).Message}）。");
                return 1;
            }

            try
            {
                var status = default(NativeMethods.ServiceStatus);

                if (NativeMethods.QueryServiceStatus(service, ref status) &&
                    status.CurrentState != NativeMethods.ServiceStopped &&
                    status.CurrentState != NativeMethods.ServiceStopPending)
                {
                    NativeMethods.ControlService(service, NativeMethods.ServiceControlStop, ref status);
                    Console.WriteLine("已请求停止服务，等待其退出 ...");
                    System.Threading.Thread.Sleep(1500);
                }

                if (!NativeMethods.DeleteService(service))
                {
                    var error = Marshal.GetLastWin32Error();
                    Console.Error.WriteLine($"错误：删除服务失败（Win32 {error}：{new Win32Exception(error).Message}）。");
                    return 1;
                }

                Console.WriteLine($"服务 {ProductInfo.AgentServiceName} 已标记删除（SCM 关闭句柄后消失）。");
                return 0;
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

    private static bool EnsureElevated(string action)
    {
        if (NativeMethods.IsCurrentProcessElevated())
        {
            return true;
        }

        Console.Error.WriteLine($"错误：{action}需要管理员权限。请以“以管理员身份运行”打开终端后重试；开发联调请直接用 --console。");
        return false;
    }

    private static string LastErrorText()
    {
        var error = Marshal.GetLastWin32Error();
        return new Win32Exception(error).Message;
    }
}
