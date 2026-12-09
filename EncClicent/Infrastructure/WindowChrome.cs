using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace EncClicent.Infrastructure;

/// <summary>
/// 无边框窗口的 Windows 原生行为补丁。
///
/// WindowStyle=None + WindowChrome 保留了自绘外观，但任务栏点击最小化/还原、
/// 双击标题栏最大化等系统行为依赖窗口的 WS_MINIMIZEBOX / WS_MAXIMIZEBOX /
/// WS_SYSMENU 样式。这里在窗口句柄创建后把这些位补回去（WPF 在状态变化时
/// 可能重写样式，所以 SourceInitialized / Loaded / StateChanged 都重放一次），
/// 并顺带启用 Win11 圆角。
/// </summary>
internal static class WindowChrome
{
    private const int GwlStyle = -16;
    private const int WsCaption = 0x00C00000;
    private const int WsSysMenu = 0x00080000;
    private const int WsMinimizeBox = 0x00020000;
    private const int WsMaximizeBox = 0x00010000;
    private const int WsThickFrame = 0x00040000;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpFrameChanged = 0x0020;

    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwcpRound = 2;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern int GetWindowLong(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern int SetWindowLong(IntPtr hWnd, int nIndex, int dwNewLong);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowPos(
        IntPtr hWnd,
        IntPtr hWndInsertAfter,
        int x,
        int y,
        int cx,
        int cy,
        uint uFlags);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    /// <summary>
    /// 补回系统窗口样式（任务栏最小化/还原、系统菜单），并启用 Win11 圆角。
    /// 明确去掉 WS_MAXIMIZEBOX / WS_THICKFRAME：禁止拖到屏幕顶部自动最大化与边缘缩放。
    /// </summary>
    public static void ApplyNativeFrame(Window window)
    {
        void Apply()
        {
            try
            {
                var handle = new WindowInteropHelper(window).Handle;

                if (handle == IntPtr.Zero)
                {
                    return;
                }

                EnableRoundedCorners(handle);

                var style = GetWindowLong(handle, GwlStyle);
                var updated = (style | WsCaption | WsSysMenu | WsMinimizeBox) & ~WsMaximizeBox & ~WsThickFrame;

                if (updated != style)
                {
                    SetWindowLong(handle, GwlStyle, updated);
                    SetWindowPos(
                        handle,
                        IntPtr.Zero,
                        0,
                        0,
                        0,
                        0,
                        SwpNoMove | SwpNoSize | SwpNoZOrder | SwpNoActivate | SwpFrameChanged);
                }
            }
            catch
            {
                // 旧系统 / 远程桌面：忽略，窗口仍可用。
            }
        }

        window.SourceInitialized += (_, _) => Apply();
        window.Loaded += (_, _) => Apply();
        window.StateChanged += (_, _) => Apply();
    }

    /// <summary>只需启用 Win11 圆角时使用（兼容旧调用点）。</summary>
    public static void EnableRoundedCorners(Window window)
    {
        try
        {
            EnableRoundedCorners(new WindowInteropHelper(window).Handle);
        }
        catch
        {
            // 忽略。
        }
    }

    private static void EnableRoundedCorners(IntPtr handle)
    {
        if (handle == IntPtr.Zero)
        {
            return;
        }

        try
        {
            var preference = DwmwcpRound;
            _ = DwmSetWindowAttribute(handle, DwmwaWindowCornerPreference, ref preference, sizeof(int));
        }
        catch
        {
            // 忽略。
        }
    }
}
