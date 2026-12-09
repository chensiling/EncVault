using System.Windows.Media;
using EncClicent.Contracts.Models;

namespace EncClicent.ViewModels;

/// <summary>页面 ViewModel 的基类：只提供稳定的 PageKey（导航与截图模式用）。</summary>
public abstract class PageViewModel : Infrastructure.ObservableObject
{
    /// <summary>页面唯一的键（与截图文件名主题对应）。</summary>
    public abstract string Key { get; }
}

/// <summary>
/// 页面与主窗口之间的最小协作接口：刷新快照、弹提示、跳转、确认。
/// 页面可以发命令，但不能自己开窗口——窗口生命周期由 MainWindow 控制。
/// </summary>
public interface IPageHost
{
    /// <summary>重新拉取一次快照（异步）。</summary>
    Task RefreshSnapshotAsync();

    /// <summary>在右下角显示一条 Toast。</summary>
    void ShowToast(string message);

    /// <summary>跳转到某个页面（可选切到页面内某个 Tab）。</summary>
    void NavigateTo(string pageKey, int? tabIndex = null);

    /// <summary>模态确认框（删除授权等破坏性操作前调用）。</summary>
    bool Confirm(string title, string message);
}

/// <summary>左侧导航项。</summary>
public sealed class NavItemViewModel : Infrastructure.ObservableObject
{
    private int _badgeCount;

    public NavItemViewModel(string key, string title, string subtitle, Geometry icon, PageViewModel page, string? chip = null)
    {
        Key = key;
        Title = title;
        Subtitle = subtitle;
        Icon = icon;
        Page = page;
        Chip = chip;
    }

    public string Key { get; }

    public string Title { get; }

    public string Subtitle { get; }

    /// <summary>矢量图标（Icons.xaml 里的 Geometry）。</summary>
    public Geometry Icon { get; }

    public PageViewModel Page { get; }

    /// <summary>附在标题后的小标签。</summary>
    public string? Chip { get; }

    /// <summary>待办徽标数字。</summary>
    public int BadgeCount
    {
        get => _badgeCount;
        set => SetProperty(ref _badgeCount, value);
    }
}

/// <summary>应用准入页的 Tab 项。</summary>
public sealed class TabItemViewModel : Infrastructure.ObservableObject
{
    private int _count;

    public TabItemViewModel(string key, string title)
    {
        Key = key;
        Title = title;
    }

    public string Key { get; }

    public string Title { get; }

    public int Count
    {
        get => _count;
        set => SetProperty(ref _count, value);
    }
}

/// <summary>登录页角色下拉项。</summary>
public sealed class RoleOption
{
    public RoleOption(UserRole role, string title, string description)
    {
        Role = role;
        Title = title;
        Description = description;
    }

    public UserRole Role { get; }

    public string Title { get; }

    public string Description { get; }
}

/// <summary>审计页类别筛选项。</summary>
public sealed class CategoryOption
{
    public CategoryOption(AuditCategory? category, string title)
    {
        Category = category;
        Title = title;
    }

    public AuditCategory? Category { get; }

    public string Title { get; }
}

/// <summary>
/// 设置页“进程白名单”一行：<see cref="TrustedImageView"/> 的界面投影。
/// 进程名从 DOS 路径取文件名（比 AppName 更贴近驱动 trusted 列表里真正写下的镜像）。
/// </summary>
public sealed class WhitelistProcessItem
{
    public WhitelistProcessItem(
        string processName,
        string appName,
        string dosPath,
        string devicePath,
        string source,
        bool disconnected = false)
    {
        ProcessName = processName;
        AppName = appName;
        DosPath = dosPath;
        DevicePath = devicePath;
        Source = source;
        IsDisconnected = disconnected;
        SourcePill = disconnected
            ? "danger"
            : source == "默认应用" ? "info" : source == "显式授权" ? "success" : "neutral";
    }

    /// <summary>进程名（镜像文件名，例如 Notepad.exe）。</summary>
    public string ProcessName { get; }

    /// <summary>应用名称（默认应用条目的显示名；显式授权时与进程名相同）。</summary>
    public string AppName { get; }

    /// <summary>DOS 路径（界面展示）。</summary>
    public string DosPath { get; }

    /// <summary>NT 设备路径（真正写进 policy.txt 的 trusted= 值，悬停可见）。</summary>
    public string DevicePath { get; }

    /// <summary>来源：“默认应用” / “显式授权”等。</summary>
    public string Source { get; }

    /// <summary>来源胶囊语义。</summary>
    public string SourcePill { get; }

    /// <summary>服务器已配置但连接失败：整行浅红提示驱动可能已锁盒。</summary>
    public bool IsDisconnected { get; }

    /// <summary>悬停提示：设备路径 + 应用名。</summary>
    public string ToolTip => $"应用：{AppName}\n进程：{ProcessName}\nDOS 路径：{DosPath}\n驱动 trusted 值：{DevicePath}\n来源：{Source}";
}

/// <summary>添加应用弹窗里的“提交流程状态”步骤。</summary>
public sealed class SubmitStepItem : Infrastructure.ObservableObject
{
    private string _state = "pending";
    private string _detail = "等待中";

    public SubmitStepItem(string title)
    {
        Title = title;
    }

    public string Title { get; }

    /// <summary>pending / running / done / failed。</summary>
    public string State
    {
        get => _state;
        set
        {
            if (SetProperty(ref _state, value))
            {
                OnPropertyChanged(nameof(IsPending), nameof(IsRunning), nameof(IsDone), nameof(IsFailed));
            }
        }
    }

    public string Detail
    {
        get => _detail;
        set => SetProperty(ref _detail, value);
    }

    public bool IsPending => State == "pending";

    public bool IsRunning => State == "running";

    public bool IsDone => State == "done";

    public bool IsFailed => State == "failed";
}
