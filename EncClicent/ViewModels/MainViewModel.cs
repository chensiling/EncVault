using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Services;

namespace EncClicent.ViewModels;

/// <summary>
/// 主窗口 ViewModel（登录后四个页面：脱密申请、进程白名单申请、服务器状态、盒子文件）。
///
/// 负责：顶栏用户/设备/Agent 状态、盒子保护横幅、快照轮询、Toast、注销（停用保护=锁盒）。
/// 页面 ViewModel 由它持有并通过 <see cref="IPageHost"/> 协作。
/// </summary>
public sealed class MainViewModel : ObservableObject, IPageHost, IDisposable
{
    private readonly AppState _state;
    private readonly DispatcherTimer _refreshTimer;
    private readonly CancellationTokenSource _lifetime = new();
    private bool _initialized;
    private bool _disposed;
    private bool _isRefreshing;
    private int _selectedTabIndex;
    private NavItemViewModel? _selectedNavItem;
    private PageViewModel? _currentPage;
    private bool _hasConnectionIssue;
    private string _connectionText = "";
    private bool _isDemoData;
    private string _demoBannerText = "";
    private string _deviceText = "—";
    private string _agentStatusTitle = "正在连接";
    private string _agentStatusDetail = "—";
    private string _agentStatusPill = "neutral";
    private string _serverStatusTitle = "服务器未配置";
    private string _serverStatusDetail = "—";
    private string _serverStatusPill = "neutral";
    private string _userNameText = "—";
    private string _roleText = "—";
    private string _avatarText = "?";
    private bool _hasProtectionIssue;
    private string _protectionIssueText = "";
    private string _protectionIssuePill = "warning";
    private bool _protectionToastShown;

    public MainViewModel(AppState state)
    {
        _state = state;
        Decrypt = new DecryptViewModel(state.Client, this);
        Whitelist = new WhitelistViewModel(state.Client, this);
        Server = new ServerViewModel(state.Client, this);
        BoxFiles = new BoxFilesViewModel();

        // 左侧导航（2026-11-15 反馈：页面导航放侧边，窗口尺寸固定）。
        NavItems = new ObservableCollection<NavItemViewModel>
        {
            new("decrypt", "脱密申请", "源文件 + 箱外目标", Icon("IconUnlock"), Decrypt),
            new("whitelist", "进程白名单申请", "服务端审批后下发", Icon("IconApps"), Whitelist),
            new("box-files", "盒子文件", "服务端下发 · 权限", Icon("IconFolder"), BoxFiles),
            new("server", "服务器状态", "真实服务端 · 设备/文件/权限", Icon("IconServer"), Server),
        };

        _selectedNavItem = NavItems[0];
        _currentPage = Decrypt;

        LogoutCommand = new AsyncRelayCommand(LogoutAsync);

        _refreshTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromSeconds(5),
        };
        _refreshTimer.Tick += async (_, _) => await RefreshSnapshotAsync();

        _isDemoData = state.IsDemo || state.Client.IsDemo;
        UpdateDemoBanner();
        UpdateSessionCard(state.Session);
        UpdateProtectionBanner(null);
    }

    // ---------------- 页面 ----------------

    /// <summary>脱密申请页。</summary>
    public DecryptViewModel Decrypt { get; }


    /// <summary>进程白名单申请页。</summary>
    public WhitelistViewModel Whitelist { get; }

    /// <summary>真实服务端状态页。</summary>
    public ServerViewModel Server { get; }

    /// <summary>盒子文件页（来源/权限展示）。</summary>
    public BoxFilesViewModel BoxFiles { get; }

    /// <summary>左侧导航项。</summary>
    public ObservableCollection<NavItemViewModel> NavItems { get; }

    /// <summary>当前选中的导航项（ListBox 双向绑定）。</summary>
    public NavItemViewModel? SelectedNavItem
    {
        get => _selectedNavItem;
        set
        {
            if (!SetProperty(ref _selectedNavItem, value) || value is null)
            {
                return;
            }

            var index = NavItems.IndexOf(value);

            if (index >= 0 && index != _selectedTabIndex)
            {
                _selectedTabIndex = index;
                OnPropertyChanged(nameof(SelectedTabIndex));
            }

            CurrentPage = value.Page;
        }
    }

    /// <summary>当前页面 ViewModel（ContentControl 按 DataTemplate 选择视图）。</summary>
    public PageViewModel? CurrentPage
    {
        get => _currentPage;
        private set => SetProperty(ref _currentPage, value);
    }

    /// <summary>当前 Tab（0=脱密申请，1=白名单申请，2=盒子文件，3=服务器状态）；截图模式也用它切页。</summary>
    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set
        {
            if (value >= 0 && value < NavItems.Count)
            {
                SelectedNavItem = NavItems[value];
            }
        }
    }

    // ---------------- 顶栏状态 ----------------

    /// <summary>是否有连接/刷新错误（顶栏红色提示条）。</summary>
    public bool HasConnectionIssue
    {
        get => _hasConnectionIssue;
        private set => SetProperty(ref _hasConnectionIssue, value);
    }

    /// <summary>连接错误说明。</summary>
    public string ConnectionText
    {
        get => _connectionText;
        private set => SetProperty(ref _connectionText, value);
    }

    /// <summary>当前是否演示数据模式。</summary>
    public bool IsDemoData
    {
        get => _isDemoData;
        private set => SetProperty(ref _isDemoData, value);
    }

    /// <summary>顶栏演示数据告警文本。</summary>
    public string DemoBannerText
    {
        get => _demoBannerText;
        private set => SetProperty(ref _demoBannerText, value);
    }

    /// <summary>设备名。</summary>
    public string DeviceText
    {
        get => _deviceText;
        private set => SetProperty(ref _deviceText, value);
    }

    /// <summary>Agent 状态标题。</summary>
    public string AgentStatusTitle
    {
        get => _agentStatusTitle;
        private set => SetProperty(ref _agentStatusTitle, value);
    }

    /// <summary>Agent 状态说明。</summary>
    public string AgentStatusDetail
    {
        get => _agentStatusDetail;
        private set => SetProperty(ref _agentStatusDetail, value);
    }

    /// <summary>Agent 状态胶囊语义（success / warning / danger / neutral）。</summary>
    public string AgentStatusPill
    {
        get => _agentStatusPill;
        private set => SetProperty(ref _agentStatusPill, value);
    }

    /// <summary>服务器连接状态标题（侧栏，与 Agent 状态同样式）。</summary>
    public string ServerStatusTitle
    {
        get => _serverStatusTitle;
        private set => SetProperty(ref _serverStatusTitle, value);
    }

    /// <summary>服务器连接状态说明。</summary>
    public string ServerStatusDetail
    {
        get => _serverStatusDetail;
        private set => SetProperty(ref _serverStatusDetail, value);
    }

    /// <summary>服务器状态胶囊语义。</summary>
    public string ServerStatusPill
    {
        get => _serverStatusPill;
        private set => SetProperty(ref _serverStatusPill, value);
    }
    /// <summary>用户名（顶栏用户卡片）。</summary>
    public string UserNameText
    {
        get => _userNameText;
        private set => SetProperty(ref _userNameText, value);
    }

    /// <summary>角色文本。</summary>
    public string RoleText
    {
        get => _roleText;
        private set => SetProperty(ref _roleText, value);
    }

    /// <summary>头像首字。</summary>
    public string AvatarText
    {
        get => _avatarText;
        private set => SetProperty(ref _avatarText, value);
    }

    /// <summary>刷新忙碌态。</summary>
    public bool IsRefreshing
    {
        get => _isRefreshing;
        private set => SetProperty(ref _isRefreshing, value);
    }

    /// <summary>注销命令。</summary>
    public AsyncRelayCommand LogoutCommand { get; }

    /// <summary>盒子保护问题横幅。</summary>
    public bool HasProtectionIssue
    {
        get => _hasProtectionIssue;
        private set => SetProperty(ref _hasProtectionIssue, value);
    }

    /// <summary>盒子保护问题说明（Agent 返回的真实原因）。</summary>
    public string ProtectionIssueText
    {
        get => _protectionIssueText;
        private set => SetProperty(ref _protectionIssueText, value);
    }

    /// <summary>保护问题横幅语义（warning / danger）。</summary>
    public string ProtectionIssuePill
    {
        get => _protectionIssuePill;
        private set => SetProperty(ref _protectionIssuePill, value);
    }

    /// <summary>Toast 请求（MainWindow 负责显示）。</summary>
    public event Action<string>? ToastRequested;

    /// <summary>注销完成（App 负责切回登录窗口）。</summary>
    public event EventHandler? LogoutRequested;

    // ---------------- 初始化与刷新 ----------------

    /// <summary>窗口显示后调用：首次拉取快照并启动 5 秒轮询（幂等）。</summary>
    public async Task InitializeAsync()
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;
        await RefreshSnapshotAsync();
        _refreshTimer.Start();
    }

    /// <summary>拉取一次快照并刷新页面；失败时保留旧数据并显示顶栏告警。</summary>
    public async Task RefreshSnapshotAsync()
    {
        if (_isRefreshing || _disposed)
        {
            return;
        }

        _isRefreshing = true;

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));

            var snapshot = await _state.Client.GetSnapshotAsync(timeout.Token);

            HasConnectionIssue = false;
            ConnectionText = "";
            ApplySnapshot(snapshot);
        }
        catch (OperationCanceledException) when (_disposed)
        {
            // 窗口关闭导致的取消：忽略。
        }
        catch (Exception exception)
        {
            HasConnectionIssue = true;
            ConnectionText = "刷新失败：" + exception.Message;
            AgentStatusTitle = _isDemoData ? "演示模式" : "Agent 连接中断";
            AgentStatusDetail = "使用上次快照数据";
            AgentStatusPill = _isDemoData ? "warning" : "danger";
            ShowToast("刷新失败，已保留上次数据：" + exception.Message);
            UpdateProtectionBanner(null, "无法连接 EncVault Agent，盒子保护状态未知：" + exception.Message);
        }
        finally
        {
            IsRefreshing = false;
        }
    }

    private void ApplySnapshot(DashboardSnapshot snapshot)
    {
        _isDemoData = _state.IsDemo || _state.Client.IsDemo;
        UpdateDemoBanner();

        Whitelist.Apply(snapshot);
        Server.Apply(snapshot);
        BoxFiles.Apply(snapshot);

        var server = snapshot.Server;

        if (server.IsOnline)
        {
            ServerStatusTitle = "服务器已连接";
            ServerStatusDetail = $"{server.Url} · 策略 v{server.PolicyVersion}";
            ServerStatusPill = "success";
        }
        else if (server.IsConfigured)
        {
            ServerStatusTitle = "服务器连接失败";
            ServerStatusDetail = string.IsNullOrWhiteSpace(server.Message) ? "连接失败" : server.Message;
            ServerStatusPill = "danger";
        }
        else
        {
            ServerStatusTitle = "服务器未配置";
            ServerStatusDetail = "在服务器状态页填写地址/证书 pin";
            ServerStatusPill = "neutral";
        }

        var status = snapshot.Status;
        DeviceText = string.IsNullOrWhiteSpace(status.DeviceName) ? "—" : status.DeviceName;

        AgentStatusTitle = _isDemoData ? "演示模式" : HasConnectionIssue ? "Agent 连接中断" : "Agent 已连接";
        AgentStatusDetail = _isDemoData
            ? "内置演示数据 · 未连接 Agent"
            : HasConnectionIssue
                ? "使用上次快照数据"
                : $"v{snapshot.AgentVersion} · {status.AgentMode}";
        AgentStatusPill = _isDemoData ? "warning" : HasConnectionIssue ? "danger" : "success";

        if (snapshot.Session is { } session)
        {
            UpdateSessionCard(session);
        }

        UpdateProtectionBanner(status);
    }

    private void UpdateProtectionBanner(DeviceStatus? status, string? reasonOverride = null)
    {
        var lifecycle = _state.Protection;

        if (!lifecycle.IsRealAgent)
        {
            HasProtectionIssue = false;
            ProtectionIssueText = "";
            return;
        }

        var armed = (status?.ProtectionArmed ?? false) || lifecycle.Armed;
        var managed = status?.ProtectionManaged ?? true;
        var driverReady = status is not null && status.DriverRunning && status.KeyServiceRunning;

        if (armed && driverReady && managed)
        {
            HasProtectionIssue = false;
            ProtectionIssueText = "";
            return;
        }

        string problem;
        string pill;

        if (!managed)
        {
            problem = "保护生命周期未由客户端管理（ManageProtection=false）：请用外部脚本加载驱动并启动密钥服务。";
            pill = "warning";
        }
        else if (armed && status is not null)
        {
            problem = "盒子状态不一致：Agent 报告已解锁，但驱动或密钥服务未运行；加密文件将 fail closed。";
            pill = "danger";
        }
        else
        {
            problem = reasonOverride
                      ?? (lifecycle.State == ProtectionLifecycleState.Failed ? lifecycle.LastFailure : null)
                      ?? (!string.IsNullOrWhiteSpace(status?.ProtectionMessage) ? status.ProtectionMessage : null)
                      ?? (!string.IsNullOrWhiteSpace(lifecycle.Message) ? lifecycle.Message : null)
                      ?? "盒子未解锁：驱动或密钥服务未就绪，盒内加密文件当前不可访问。";
            pill = lifecycle.State == ProtectionLifecycleState.Failed ? "danger" : "warning";
        }

        ProtectionIssueText = problem;
        ProtectionIssuePill = pill;
        HasProtectionIssue = true;

        if (!_protectionToastShown)
        {
            _protectionToastShown = true;
            ShowToast("盒子未解锁：" + problem);
        }
    }

    private void UpdateDemoBanner()
    {
        DemoBannerText = "演示数据 · Agent 未连接";
    }

    private void UpdateSessionCard(LoginSession? session)
    {
        if (session is null)
        {
            UserNameText = "未登录";
            RoleText = "—";
            AvatarText = "?";
            return;
        }

        UserNameText = session.UserName;
        RoleText = DisplayText.Role(session.Role);
        AvatarText = string.IsNullOrEmpty(session.UserName) ? "?" : session.UserName[..1];
    }

    // ---------------- IPageHost ----------------

    /// <inheritdoc />
    public void ShowToast(string message) => ToastRequested?.Invoke(message);

    /// <inheritdoc />
    public bool Confirm(string title, string message) =>
        MessageBox.Show(
            message,
            title,
            MessageBoxButton.OKCancel,
            MessageBoxImage.Warning,
            MessageBoxResult.Cancel) == MessageBoxResult.OK;

    /// <inheritdoc />
    public void NavigateTo(string pageKey, int? tabIndex = null)
    {
        var item = NavItems.FirstOrDefault(nav =>
            string.Equals(nav.Key, pageKey, StringComparison.OrdinalIgnoreCase));

        if (item is not null)
        {
            SelectedNavItem = item;
        }
    }

    private static Geometry Icon(string key)
    {
        if (Application.Current?.TryFindResource(key) is Geometry geometry)
        {
            return geometry;
        }

        return Geometry.Parse("M0 0 H24 V24 H0 Z");
    }

    // ---------------- 注销 ----------------

    private async Task LogoutAsync()
    {
        if (!Views.LogoutDialog.Show(
                Application.Current?.MainWindow,
                "退出登录并锁定盒子",
                "确定要退出当前会话吗？退出后密钥服务会停止，盒子进入锁定状态：盒内加密文件不可访问（驱动保留加载以阻止明文写入）。"))
        {
            return;
        }

        try
        {
            await _state.Client.LogoutAsync(_state.Session?.UserName, CancellationToken.None);
        }
        catch
        {
            // 注销失败不阻止本地退出：会话只影响界面状态。
        }

        // 注销 = 锁定盒子：停用保护（停止密钥服务）。最多等 2~3 秒，失败只提示不阻塞。
        if (_state.Protection.IsRealAgent)
        {
            try
            {
                await _state.Protection.DeactivateAsync(ProtectionLifecycle.DeactivationTimeout);
            }
            catch (Exception exception)
            {
                ClientLog.WriteProtection("注销：调用 DeactivateProtection 异常：" + exception.Message);
            }

            if (_state.Protection.LastFailure is { } failure)
            {
                ClientLog.WriteProtection("注销：盒子锁定失败：" + failure);

                MessageBox.Show(
                    "会话已注销，但盒子锁定失败：\n\n" + failure +
                    "\n\n密钥服务可能仍在运行，盒内加密文件仍可能被白名单进程访问。\n客户端日志：" +
                    ClientLog.LogFilePath,
                    "盒子锁定失败",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
            else
            {
                ShowToast("已注销，盒子已锁定：密钥服务已停止，盒内加密文件不可访问。");
                await Task.Delay(700);
            }
        }

        _state.Session = null;
        _refreshTimer.Stop();
        LogoutRequested?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>窗口关闭时调用。</summary>
    public void Stop()
    {
        _refreshTimer.Stop();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _refreshTimer.Stop();
        _lifetime.Cancel();
        _lifetime.Dispose();
    }
}
