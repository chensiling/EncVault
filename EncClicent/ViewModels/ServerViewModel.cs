using System.Collections.ObjectModel;
using System.Windows.Media;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Services;

namespace EncClicent.ViewModels;

/// <summary>
/// 服务器状态页（真实服务端对接的第一片）：展示 EncVault.Server 的设备数、
/// 策略版本、文件/权限/删除数量和文件列表，并允许配置服务端地址与证书 pin。
///
/// 本页只读展示服务端状态；写操作由服务端管理台完成。
/// </summary>
public sealed class ServerViewModel : PageViewModel
{
    private readonly IAgentClient _client;
    private readonly IPageHost _host;
    private bool _loadedFromSnapshot;
    private string _tenantId = "dev-tenant";
    private int _offlineTtlHours = 24;
    private string _url = "";
    private string _certPin = "";
    private string _enrollCode = "";
    private bool _deliveryEnabled = true;
    private string _stateText = "未配置";
    private string _message = "尚未配置真实服务端。";
    private int _policyVersion;
    private int _rootCount;
    private int _trustedCount;
    private int _deviceCount;
    private int _fileCount;
    private int _deliveredCount;
    private int _pendingDeletions;
    private bool _isBusy;
    private string _selectedTab = "status";

    public ServerViewModel(IAgentClient client, IPageHost host)
    {
        _client = client;
        _host = host;
        RecentAudit = new ObservableCollection<ServerAuditItem>();
        SaveCommand = new AsyncRelayCommand(SaveAsync);
        RefreshCommand = new AsyncRelayCommand(() => _host.RefreshSnapshotAsync());
    }

    public override string Key => "server";

    public string Url
    {
        get => _url;
        set => SetProperty(ref _url, value);
    }

    public string CertPin
    {
        get => _certPin;
        set => SetProperty(ref _certPin, value);
    }

    /// <summary>设备注册码；首次接入时由管理员提供。</summary>
    public string EnrollCode
    {
        get => _enrollCode;
        set => SetProperty(ref _enrollCode, value);
    }

    /// <summary>是否启动文件下发。</summary>
    public bool DeliveryEnabled
    {
        get => _deliveryEnabled;
        set => SetProperty(ref _deliveryEnabled, value);
    }

    public string StateText
    {
        get => _stateText;
        private set => SetProperty(ref _stateText, value);
    }

    public string Message
    {
        get => _message;
        private set => SetProperty(ref _message, value);
    }

    public int PolicyVersion
    {
        get => _policyVersion;
        private set => SetProperty(ref _policyVersion, value);
    }

    public int RootCount
    {
        get => _rootCount;
        private set => SetProperty(ref _rootCount, value);
    }

    public int TrustedCount
    {
        get => _trustedCount;
        private set => SetProperty(ref _trustedCount, value);
    }

    public int DeviceCount
    {
        get => _deviceCount;
        private set => SetProperty(ref _deviceCount, value);
    }

    public int FileCount
    {
        get => _fileCount;
        private set => SetProperty(ref _fileCount, value);
    }

    public int DeliveredCount
    {
        get => _deliveredCount;
        private set => SetProperty(ref _deliveredCount, value);
    }

    public int PendingDeletions
    {
        get => _pendingDeletions;
        private set => SetProperty(ref _pendingDeletions, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set => SetProperty(ref _isBusy, value);
    }

    /// <summary>当前是否选中“服务端状态”标签页。</summary>
    public bool IsStatusTab
    {
        get => _selectedTab == "status";
        set
        {
            if (value)
            {
                SelectTab("status");
            }
        }
    }

    /// <summary>当前是否选中“最近服务器事件”标签页。</summary>
    public bool IsEventsTab
    {
        get => _selectedTab == "events";
        set
        {
            if (value)
            {
                SelectTab("events");
            }
        }
    }

    /// <summary>服务端最近审计事件（只读）。</summary>
    public ObservableCollection<ServerAuditItem> RecentAudit { get; }

    /// <summary>是否有服务端事件（空状态提示用）。</summary>
    public bool HasRecentAudit => RecentAudit.Count > 0;

    public AsyncRelayCommand SaveCommand { get; }

    public AsyncRelayCommand RefreshCommand { get; }

    public void Apply(DashboardSnapshot snapshot)
    {
        _tenantId = snapshot.Config.TenantId;
        _offlineTtlHours = snapshot.Config.OfflineTtlHours;

        if (!_loadedFromSnapshot)
        {
            _loadedFromSnapshot = true;
            Url = snapshot.Config.ServerUrl;
            CertPin = snapshot.Config.ServerCertPin;
            EnrollCode = snapshot.Config.ServerEnrollCode;
            DeliveryEnabled = snapshot.Config.ServerDeliveryEnabled;
        }

        var server = snapshot.Server;

        StateText = server.State switch
        {
            "online" => "已连接",
            "error" => "连接失败",
            _ => "未配置",
        };

        Message = string.IsNullOrWhiteSpace(server.Message) ? "—" : server.Message;
        PolicyVersion = server.PolicyVersion;
        RootCount = server.RootCount;
        TrustedCount = server.TrustedCount;
        DeviceCount = server.DeviceCount;
        FileCount = server.FileCount;
        DeliveredCount = server.DeliveredCount;
        PendingDeletions = server.PendingDeletions;

        RecentAudit.Clear();

        foreach (var audit in server.RecentAudit)
        {
            RecentAudit.Add(new ServerAuditItem(audit));
        }

        OnPropertyChanged(nameof(HasRecentAudit));
    }

    private void SelectTab(string tab)
    {
        if (string.Equals(_selectedTab, tab, StringComparison.Ordinal))
        {
            return;
        }

        _selectedTab = tab;
        OnPropertyChanged(nameof(IsStatusTab), nameof(IsEventsTab));
    }

    private async Task SaveAsync()
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;

        try
        {
            var reply = await _client.SetPreferencesAsync(new SetPreferencesPayload
            {
                TenantId = _tenantId,
                ServerUrl = Url,
                ServerCertPin = CertPin,
                ServerEnrollCode = EnrollCode,
                ServerDeliveryEnabled = DeliveryEnabled,
                OfflineTtlHours = _offlineTtlHours,
                OperatorName = "ui",
            }, CancellationToken.None);

            Message = reply.Message;

            if (!string.IsNullOrWhiteSpace(Url))
            {
                // 配置变化后重启密钥服务：新的 EncService 以 --server 模式启动，
                // 拉取签名 policy 并下发到驱动；复用旧进程会沿用旧配置。
                var stop = await _client.DeactivateProtectionAsync(new ProtectionActionRequest
                {
                    OperatorName = "ui",
                }, CancellationToken.None);

                var start = await _client.ActivateProtectionAsync(new ProtectionActionRequest
                {
                    OperatorName = "ui",
                }, CancellationToken.None);

                Message = Message + (start.Success
                    ? "；保护已按服务端模式重载并下发策略。"
                    : "；保护重载失败：" + start.Message);
                _host.ShowToast(start.Success ? "服务端策略已重载" : "服务端策略重载失败");
            }
            else
            {
                _host.ShowToast("服务端配置已保存");
            }

            await _host.RefreshSnapshotAsync();
        }
        catch (Exception exception)
        {
            Message = "保存失败：" + exception.Message;
            _host.ShowToast("服务端配置保存失败");
        }
        finally
        {
            IsBusy = false;
        }
    }
}

/// <summary>服务器审计事件行。</summary>
public sealed class ServerAuditItem
{
    private static readonly Brush DeliveredBackground = MakeBrush(0xDB, 0xEA, 0xFE);
    private static readonly Brush DeliveredForeground = MakeBrush(0x1D, 0x4E, 0xD8);
    private static readonly Brush PermissionBackground = MakeBrush(0xFE, 0xF3, 0xC7);
    private static readonly Brush PermissionForeground = MakeBrush(0xB4, 0x53, 0x09);
    private static readonly Brush AccessBackground = MakeBrush(0xDC, 0xFC, 0xE7);
    private static readonly Brush AccessForeground = MakeBrush(0x15, 0x80, 0x3D);
    private static readonly Brush DeniedBackground = MakeBrush(0xFE, 0xE2, 0xE2);
    private static readonly Brush DeniedForeground = MakeBrush(0xB9, 0x1C, 0x1C);
    private static readonly Brush DeleteBackground = MakeBrush(0xFC, 0xE7, 0xF3);
    private static readonly Brush DeleteForeground = MakeBrush(0xBE, 0x18, 0x5D);
    private static readonly Brush DeviceBackground = MakeBrush(0xE0, 0xF2, 0xFE);
    private static readonly Brush DeviceForeground = MakeBrush(0x03, 0x69, 0xA1);
    private static readonly Brush PolicyBackground = MakeBrush(0xED, 0xE9, 0xFE);
    private static readonly Brush PolicyForeground = MakeBrush(0x6D, 0x28, 0xD9);
    private static readonly Brush RenameBackground = MakeBrush(0xF1, 0xF5, 0xF9);
    private static readonly Brush RenameForeground = MakeBrush(0x47, 0x55, 0x69);
    private static readonly Brush DefaultBackground = MakeBrush(0xF1, 0xF5, 0xF9);
    private static readonly Brush DefaultForeground = MakeBrush(0x47, 0x55, 0x69);
    private static readonly Brush SuccessForeground = MakeBrush(0x15, 0x80, 0x3D);
    private static readonly Brush FailureForeground = MakeBrush(0xB9, 0x1C, 0x1C);

    public ServerAuditItem(ServerAuditView audit)
    {
        Type = audit.Type;
        Time = string.IsNullOrWhiteSpace(audit.Time) ? audit.ReceivedUtc : audit.Time;
        Detail = !string.IsNullOrWhiteSpace(audit.TargetPath)
            ? audit.TargetPath
            : (!string.IsNullOrWhiteSpace(audit.Path) ? audit.Path : audit.ServerFileId);
        Status = audit.Status;
    }

    public string Type { get; }

    public string Time { get; }

    public string Detail { get; }

    public int Status { get; }

    /// <summary>表格里的状态文本（0 = 成功，其它按失败展示）。</summary>
    public string StatusText => Status == 0 ? "成功" : "失败";

    /// <summary>事件类型胶囊背景色（不同事件类型不同颜色）。</summary>
    public Brush TypeBackground => Type switch
    {
        "下发文件" => DeliveredBackground,
        "权限变更" => PermissionBackground,
        "访问文件" => AccessBackground,
        "拒绝访问" or "拒绝写入" => DeniedBackground,
        "删除文件" => DeleteBackground,
        "设备上线" => DeviceBackground,
        "策略更新" => PolicyBackground,
        "文件重命名" => RenameBackground,
        _ => DefaultBackground,
    };

    /// <summary>事件类型胶囊文字色。</summary>
    public Brush TypeForeground => Type switch
    {
        "下发文件" => DeliveredForeground,
        "权限变更" => PermissionForeground,
        "访问文件" => AccessForeground,
        "拒绝访问" or "拒绝写入" => DeniedForeground,
        "删除文件" => DeleteForeground,
        "设备上线" => DeviceForeground,
        "策略更新" => PolicyForeground,
        "文件重命名" => RenameForeground,
        _ => DefaultForeground,
    };

    /// <summary>状态文字色（成功绿 / 失败红）。</summary>
    public Brush StatusForeground => Status == 0 ? SuccessForeground : FailureForeground;

    private static Brush MakeBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}