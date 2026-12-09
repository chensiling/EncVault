using System.IO;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Services;

namespace EncClicent.ViewModels;

/// <summary>
/// 登录页 ViewModel。
///
/// 本地会话：登录成功后由 Agent 解锁盒子；页面字段与登录命令保持不变。
/// </summary>
public sealed class LoginViewModel : ObservableObject, IDisposable
{
    private readonly AppState _state;
    private readonly DispatcherTimer _pingTimer;
    private readonly CancellationTokenSource _lifetime = new();
    private string _userName = Environment.UserName;
    private bool _isDemoMode;
    private string _agentStatusText = "正在检测 Agent…";
    private string _agentStatusTag = "neutral";
    private string _agentDetail = "命名管道连接中";
    private bool _isBusy;
    private bool _isActivating;
    private string? _errorMessage;
    private string _protectionNotice = "";
    private bool _disposed;

    public LoginViewModel(AppState state)
    {
        _state = state;
        _isDemoMode = state.IsDemo;

        LoginCommand = new AsyncRelayCommand(LoginAsync, CanLogin);
        RetryProtectionCommand = new AsyncRelayCommand(RequestRetryProtectionAsync);
        _state.Protection.StateChanged += OnProtectionStateChanged;

        _pingTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromSeconds(4),
        };
        _pingTimer.Tick += async (_, _) => await ProbeAgentAsync();
    }

    /// <summary>登录用户名。</summary>
    public string UserName
    {
        get => _userName;
        set => SetProperty(ref _userName, value);
    }

    /// <summary>是否使用演示数据登录（Agent 未运行/离线预览界面时使用）。</summary>
    public bool IsDemoMode
    {
        get => _isDemoMode;
        set
        {
            if (!SetProperty(ref _isDemoMode, value))
            {
                return;
            }

            UpdateDemoStatus();
            CommandManager.InvalidateRequerySuggested();
            OnPropertyChanged(nameof(LoginButtonEnabled), nameof(LoginButtonText));
        }
    }

    /// <summary>服务端连接说明。</summary>
    public string ServerText => "服务端：本地登录";

    /// <summary>当前设备名（云主机）。</summary>
    public string DeviceText => Environment.MachineName;

    /// <summary>Agent 连接状态文本（胶囊）。</summary>
    public string AgentStatusText
    {
        get => _agentStatusText;
        private set => SetProperty(ref _agentStatusText, value);
    }

    /// <summary>Agent 连接状态胶囊语义（success / warning / info / neutral）。</summary>
    public string AgentStatusTag
    {
        get => _agentStatusTag;
        private set => SetProperty(ref _agentStatusTag, value);
    }

    /// <summary>连接状态补充说明。</summary>
    public string AgentDetail
    {
        get => _agentDetail;
        private set => SetProperty(ref _agentDetail, value);
    }

    /// <summary>登录/解锁忙碌态。</summary>
    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(LoginButtonText), nameof(LoginButtonEnabled), nameof(LoginStepText));
            }
        }
    }

    /// <summary>是否正在解锁盒子（登录成功后、进入主窗口前）。</summary>
    public bool IsActivating
    {
        get => _isActivating;
        private set
        {
            if (SetProperty(ref _isActivating, value))
            {
                OnPropertyChanged(nameof(LoginButtonText), nameof(LoginStepText));
            }
        }
    }

    /// <summary>登录按钮文本。</summary>
    public string LoginButtonText => IsBusy
        ? IsActivating ? "正在解锁盒子…" : "正在登录…"
        : !CanLogin() ? "驱动未加载，无法登录" : "登录 EncVault";

    /// <summary>登录步骤说明。</summary>
    public string LoginStepText => IsBusy
        ? IsActivating ? "登录成功，正在加载驱动并启动密钥服务（解锁盒子）…" : "正在通过 EncVault Agent 建立本地会话…"
        : "登录成功后自动解锁盒子：加载驱动并启动密钥服务。";

    /// <summary>保护生命周期提示（例如启动失败/注销后盒子已锁定）。</summary>
    public string ProtectionNotice
    {
        get => _protectionNotice;
        private set
        {
            if (SetProperty(ref _protectionNotice, value))
            {
                OnPropertyChanged(nameof(HasProtectionNotice));
            }
        }
    }

    /// <summary>是否显示保护生命周期提示。</summary>
    public bool HasProtectionNotice => !string.IsNullOrWhiteSpace(ProtectionNotice);

    /// <summary>登录按钮可用性：驱动+密钥服务就绪才允许登录（演示模式/验收跳过例外）。</summary>
    public bool LoginButtonEnabled => CanLogin();

    /// <summary>当前是否因保护未就绪而不能登录。</summary>
    public bool IsProtectionBlocked =>
        !_state.IsDemo && !_state.SkipStartupProtection && !_state.Protection.Armed;

    /// <summary>重试加载驱动/密钥服务（交给 App 重新走启动检查）。</summary>
    public AsyncRelayCommand RetryProtectionCommand { get; }

    /// <summary>保护未就绪时用户点“重试加载”。</summary>
    public event EventHandler? RetryProtectionRequested;

    /// <summary>内联校验/连接错误。</summary>
    public string? ErrorMessage
    {
        get => _errorMessage;
        private set
        {
            if (SetProperty(ref _errorMessage, value))
            {
                OnPropertyChanged(nameof(HasError));
            }
        }
    }

    /// <summary>是否显示错误行。</summary>
    public bool HasError => !string.IsNullOrWhiteSpace(ErrorMessage);

    /// <summary>页脚版本信息。</summary>
    public string VersionText => $"v{EncClicent.Contracts.ProductInfo.Version}";

    /// <summary>登录命令。</summary>
    public AsyncRelayCommand LoginCommand { get; }

    /// <summary>登录成功事件；App 收到后打开主窗口。</summary>
    public event EventHandler<LoginSession>? LoginSucceeded;

    /// <summary>窗口打开后调用：显示保护状态并启动 Agent 探测轮询。</summary>
    public async Task StartAsync()
    {
        if (!_state.IsDemo && !_state.SkipStartupProtection && !_state.Protection.Armed)
        {
            ProtectionNotice = _state.StartupProtectionError
                               ?? _state.Protection.Message
                               ?? "驱动/密钥服务未加载，无法登录。";
        }
        else if (_state.Protection.State is ProtectionLifecycleState.Locked or ProtectionLifecycleState.Failed)
        {
            ProtectionNotice = _state.Protection.Message;
        }

        if (_state.IsDemo)
        {
            AgentStatusText = "演示模式";
            AgentStatusTag = "warning";
            AgentDetail = "未连接 Agent，使用内置演示数据";
            return;
        }

        await ProbeAgentAsync();
        _pingTimer.Start();
    }

    private void OnProtectionStateChanged(object? sender, EventArgs e)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            RefreshProtectionState();
        }
        else
        {
            dispatcher.BeginInvoke(new Action(RefreshProtectionState));
        }
    }

    /// <summary>保护状态变化后刷新按钮/提示（App 的启动检查也会调用）。</summary>
    public void RefreshProtectionState()
    {
        if (_disposed)
        {
            return;
        }

        if (!_state.IsDemo && !_state.SkipStartupProtection && !_state.Protection.Armed)
        {
            ProtectionNotice = _state.StartupProtectionError
                               ?? _state.Protection.Message
                               ?? "驱动/密钥服务未加载，无法登录。";
        }
        else
        {
            ErrorMessage = null;
        }

        CommandManager.InvalidateRequerySuggested();
        OnPropertyChanged(nameof(LoginButtonEnabled), nameof(LoginButtonText),
            nameof(IsProtectionBlocked), nameof(HasProtectionNotice));
    }

    private async Task ProbeAgentAsync()
    {
        if (_disposed || _state.IsDemo || _state.Client.IsDemo)
        {
            return;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            timeout.CancelAfter(TimeSpan.FromMilliseconds(900));
            var reply = await _state.Client.PingAsync(timeout.Token);

            _state.AgentReachable = true;
            _state.AgentError = null;
            AgentStatusText = "Agent 已连接";
            AgentStatusTag = "success";
            AgentDetail = $"{EncClicent.Contracts.ProductInfo.AgentDisplayName} v{reply.AgentVersion} · 管道 {reply.PipeName}";
        }
        catch (Exception exception) when (exception is AgentException or IOException or TimeoutException or OperationCanceledException or ObjectDisposedException)
        {
            _state.AgentReachable = false;
            _state.AgentError = exception.Message;

            AgentStatusText = "Agent 未连接";
            AgentStatusTag = "warning";
            AgentDetail = "请先启动 EncVault Agent（服务或控制台）；如只想浏览界面，可勾选下方“演示模式”。";
        }
    }

    private void UpdateDemoStatus()
    {
        if (IsDemoMode)
        {
            AgentStatusText = "演示数据";
            AgentStatusTag = "warning";
            AgentDetail = "不连接 Agent，使用内置演示数据（界面会明确标注）";
            return;
        }

        if (_state.AgentReachable)
        {
            AgentStatusText = "Agent 已连接";
            AgentStatusTag = "success";
            AgentDetail = "登录将通过命名管道交给 Agent 处理";
        }
        else
        {
            AgentStatusText = "Agent 未连接";
            AgentStatusTag = "danger";
            AgentDetail = "请启动 EncVault Agent，或勾选“演示模式”。";
        }
    }

    private bool CanLogin()
    {
        if (IsBusy)
        {
            return false;
        }

        return _state.IsDemo || _state.SkipStartupProtection || _state.Protection.Armed;
    }

    private Task RequestRetryProtectionAsync()
    {
        ErrorMessage = "正在重新加载驱动和密钥服务…";
        RetryProtectionRequested?.Invoke(this, EventArgs.Empty);
        return Task.CompletedTask;
    }

    private async Task LoginAsync()
    {
        ErrorMessage = null;

        if (!CanLogin())
        {
            ErrorMessage = _state.StartupProtectionError
                ?? _state.Protection.Message
                ?? "驱动/密钥服务未加载，登录按钮不可用；请先解决保护启动错误。";
            return;
        }

        if (string.IsNullOrWhiteSpace(UserName))
        {
            ErrorMessage = "请输入用户名。";
            return;
        }

        IsBusy = true;

        try
        {
            if (IsDemoMode)
            {
                _state.UseDemoClient();
            }
            else
            {
                _state.UsePipeClient();
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));

            // 本地会话：租户/角色取默认值。
            var session = await _state.Client.LoginAsync(
                new LoginRequest
                {
                    UserName = UserName.Trim(),
                    TenantId = "acme",
                    Role = UserRole.User,
                },
                timeout.Token);

            _state.Session = session;

            // 真实 Agent 模式：登录成功后由 Agent 解锁盒子。
            if (!IsDemoMode && !_state.Client.IsDemo)
            {
                IsActivating = true;

                try
                {
                    using var guard = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
                    guard.CancelAfter(ProtectionLifecycle.ActivationTimeout + TimeSpan.FromSeconds(5));
                    await _state.Protection.ActivateAsync(guard.Token);
                }
                finally
                {
                    IsActivating = false;
                }
            }

            _pingTimer.Stop();
            LoginSucceeded?.Invoke(this, session);
        }
        catch (AgentException exception)
        {
            ErrorMessage = IsDemoMode
                ? "演示登录失败：" + exception.Message
                : "无法连接 EncVault Agent：" + exception.Message + "。请启动 Agent，或勾选“演示模式”。";
        }
        catch (Exception exception) when (exception is IOException or TimeoutException or OperationCanceledException or ObjectDisposedException)
        {
            ErrorMessage = "登录超时或连接中断：" + exception.Message + "。可勾选“演示模式”继续。";
        }
        catch (Exception exception)
        {
            ErrorMessage = "登录失败：" + exception.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _state.Protection.StateChanged -= OnProtectionStateChanged;
        _pingTimer.Stop();
        _lifetime.Cancel();
        _lifetime.Dispose();
    }
}
