using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace EncClicent.Infrastructure;

/// <summary>
/// WinExe 没有自带控制台：截图自检 / 生命周期自检这类“命令行模式”需要
/// 附加到父进程（PowerShell / cmd）的控制台，才能把路径与断言输出给脚本。
/// </summary>
public static class ConsoleBridge
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(int processId);

    /// <summary>尝试附加父控制台；没有父控制台（资源管理器双击）时返回 false，不抛异常。</summary>
    public static bool AttachParentConsole()
    {
        try
        {
            if (!AttachConsole(-1))
            {
                return false;
            }

            var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false))
            {
                AutoFlush = true,
            };
            Console.SetOut(stdout);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
