using System.IO;
using System.Windows.Input;
using System.Windows.Threading;
using EncClicent.Contracts.Ipc;
using EncClicent.Infrastructure;
using EncClicent.Services;

namespace EncClicent.ViewModels;

/// <summary>
/// 脱密申请页：UI 只提交源/目标/理由，由 Agent 调用 EncService 审批并签发
/// 一次性 token；明文只在目标位置落盘。配置服务端时走服务端审批。
/// </summary>
public sealed class DecryptViewModel : PageViewModel
{
    private readonly IAgentClient _client;
    private readonly IPageHost _host;
    private string _sourcePath = "";
    private string _destinationPath = "";
    private string _reason = "界面脱密申请";
    private string _token = "";
    private string _statusText = "";
    private string _expiresText = "";
    private bool _hasToken;
    private string _serverRequestId = "";
    private string _serverState = "";
    private bool _serverApproved;
    private DispatcherTimer? _approvalTimer;
    private string _destinationDirectory = "";

    public DecryptViewModel(IAgentClient client, IPageHost host)
    {
        _client = client;
        _host = host;

        RequestCommand = new AsyncRelayCommand(RequestAsync, CanRequest);
        ExportCommand = new AsyncRelayCommand(ExportAsync, CanExport);
        BrowseSourceCommand = new RelayCommand(BrowseSource);
        BrowseDestinationCommand = new RelayCommand(BrowseDestination);

    }

    public override string Key => "decrypt";

    public AsyncRelayCommand RequestCommand { get; }

    public AsyncRelayCommand ExportCommand { get; }
    /// <summary>选择盒内源文件。</summary>
    public RelayCommand BrowseSourceCommand { get; }

    /// <summary>选择箱外目标目录。</summary>
    public RelayCommand BrowseDestinationCommand { get; }

    public string SourcePath
    {
        get => _sourcePath;
        set
        {
            if (SetProperty(ref _sourcePath, value)) CommandManager.InvalidateRequerySuggested();
        }
    }

    public string DestinationPath
    {
        get => _destinationPath;
        set
        {
            if (SetProperty(ref _destinationPath, value)) CommandManager.InvalidateRequerySuggested();
        }
    }

    public string Reason
    {
        get => _reason;
        set => SetProperty(ref _reason, value);
    }

    public string Token
    {
        get => _token;
        private set
        {
            if (SetProperty(ref _token, value)) CommandManager.InvalidateRequerySuggested();
        }
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public string ExpiresText
    {
        get => _expiresText;
        private set => SetProperty(ref _expiresText, value);
    }

    /// <summary>服务端解密申请 ID；空=本地 token 流程。</summary>
    public string ServerRequestIdText => _serverRequestId;

    /// <summary>服务端申请状态（pending/approved/rejected/used）。</summary>
    public string ServerStateText => string.IsNullOrWhiteSpace(_serverState)
        ? "—"
        : _serverState;

    /// <summary>是否走服务端审批流程。</summary>
    public bool HasServerRequest => !string.IsNullOrWhiteSpace(_serverRequestId);

    /// <summary>服务端审批是否已批准。</summary>
    public bool IsServerApproved => _serverApproved;

    /// <summary>服务端审批状态说明。</summary>
    public string ServerApprovalText => !HasServerRequest
        ? "本地流程：未配置服务端，使用本地管理员 token。"
        : _serverApproved
            ? $"服务端已批准（{_serverRequestId}），可以执行脱密导出。"
            : _serverState == "rejected"
                ? $"服务端已拒绝（{_serverRequestId}），不能导出。"
                : $"等待服务端批准（{_serverRequestId}）；请在 Web 管理台“解密批准”中审核。";

    private bool CanExport() => _hasToken || (_serverApproved && HasServerRequest);

    private void BrowseSource()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择盒内加密文件",
            CheckFileExists = true,
            Multiselect = false,
            Filter = "加密文件 (*.enc;*.*)|*.enc;*.*",
        };

        if (dialog.ShowDialog() == true)
        {
            SourcePath = dialog.FileName;
            UpdateDefaultDestination();
        }
    }

    private void BrowseDestination()
    {
        var dialog = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "选择脱密目标目录（必须箱外）",
            Multiselect = false,
        };

        if (dialog.ShowDialog() == true)
        {
            _destinationDirectory = dialog.FolderName;
            UpdateDefaultDestination();
        }
    }

    private void UpdateDefaultDestination()
    {
        if (string.IsNullOrWhiteSpace(SourcePath))
        {
            return;
        }

        var directory = _destinationDirectory;

        if (string.IsNullOrWhiteSpace(directory) && !string.IsNullOrWhiteSpace(DestinationPath))
        {
            directory = Path.GetDirectoryName(DestinationPath) ?? "";
        }

        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            directory = Directory.Exists(@"C:\testbox-out")
                ? @"C:\testbox-out"
                : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        if (string.IsNullOrWhiteSpace(directory))
        {
            return;
        }

        _destinationDirectory = directory;

        var name = Path.GetFileNameWithoutExtension(SourcePath);
        var extension = Path.GetExtension(SourcePath);

        if (string.IsNullOrWhiteSpace(name))
        {
            return;
        }

        DestinationPath = Path.Combine(directory, name + "-已解密" + extension);
    }

    private void StartApprovalPolling()
    {
        StopApprovalPolling();
        _approvalTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _approvalTimer.Tick += async (_, _) => await RefreshApprovalAsync().ConfigureAwait(true);
        _approvalTimer.Start();
    }

    private void StopApprovalPolling()
    {
        _approvalTimer?.Stop();
        _approvalTimer = null;
    }

    private async Task RefreshApprovalAsync()
    {
        if (!HasServerRequest)
        {
            StopApprovalPolling();
            return;
        }

        try
        {
            var reply = await _client.GetServerDecryptRequestAsync(
                new GetServerDecryptRequestPayload { RequestId = _serverRequestId },
                CancellationToken.None).ConfigureAwait(true);

            _serverState = reply.Request.State;
            _serverApproved = string.Equals(_serverState, "approved", StringComparison.OrdinalIgnoreCase);

            if (_serverApproved)
            {
                if (!string.IsNullOrWhiteSpace(reply.Token))
                {
                    Token = reply.Token;
                    _hasToken = true;
                    ExpiresText = reply.ExpiresUnix > 0
                        ? "token 有效期至 " + DateTimeOffset.FromUnixTimeSeconds(reply.ExpiresUnix).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                        : "本地 token 已签发";
                    StatusText = "服务端已批准，一次性 token 已签发；可以执行脱密导出。";
                }
                else
                {
                    ExpiresText = "服务端已批准（token 尚未签发）";
                    StatusText = reply.Message;
                }

                StopApprovalPolling();
            }
            else if (string.Equals(_serverState, "rejected", StringComparison.OrdinalIgnoreCase))
            {
                StatusText = "服务端已拒绝本次解密申请。";
                ExpiresText = "服务端已拒绝";
                StopApprovalPolling();
            }
            else
            {
                StatusText = $"等待服务端批准（当前状态：{_serverState}）。";
            }

            OnPropertyChanged(nameof(IsServerApproved), nameof(ServerStateText), nameof(ServerApprovalText));
            CommandManager.InvalidateRequerySuggested();
        }
        catch (Exception exception)
        {
            StatusText = "查询服务端审批状态失败：" + exception.Message;
        }
    }

    private bool CanRequest() =>
        !string.IsNullOrWhiteSpace(_sourcePath) && !string.IsNullOrWhiteSpace(_destinationPath);

    private async Task RequestAsync()
    {
        try
        {
            var reply = await _client.CreateDecryptRequestAsync(new CreateDecryptRequestPayload
            {
                SourcePath = _sourcePath.Trim(),
                DestinationPath = _destinationPath.Trim(),
                Reason = string.IsNullOrWhiteSpace(_reason) ? "界面脱密申请" : _reason.Trim(),
            }, CancellationToken.None).ConfigureAwait(true);

            if (reply.RequiresServerApproval && !string.IsNullOrWhiteSpace(reply.ServerRequestId))
            {
                _serverRequestId = reply.ServerRequestId;
                _serverState = reply.ServerState;
                _serverApproved = false;
                _hasToken = false;
                Token = "";
                Token = "";
                ExpiresText = "等待服务端批准";
                StatusText = reply.Message;
                OnPropertyChanged(nameof(HasServerRequest), nameof(IsServerApproved),
                    nameof(ServerRequestIdText), nameof(ServerStateText), nameof(ServerApprovalText));
                _host.ShowToast("解密申请已提交服务端，等待批准。");
                StartApprovalPolling();
            }
            else
            {
                Token = reply.Token;
                _hasToken = !string.IsNullOrWhiteSpace(reply.Token);
                ExpiresText = reply.ExpiresUnix > 0
                    ? DateTimeOffset.FromUnixTimeSeconds(reply.ExpiresUnix).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                    : "";
                StatusText = reply.Message;
                _host.ShowToast("一次性脱密 token 已签发，可以执行导出。");
            }
        }
        catch (Exception exception)
        {
            StatusText = "审批失败：" + exception.Message;
            _host.ShowToast(StatusText);
        }

        CommandManager.InvalidateRequerySuggested();
    }

    private async Task ExportAsync()
    {
        try
        {
            var reply = await _client.ExecuteDecryptExportAsync(new ExecuteDecryptExportPayload
            {
                SourcePath = _sourcePath.Trim(),
                DestinationPath = _destinationPath.Trim(),
                Token = _token,
                ServerRequestId = _serverRequestId,
                Reason = string.IsNullOrWhiteSpace(_reason) ? "界面脱密导出" : _reason.Trim(),
            }, CancellationToken.None).ConfigureAwait(true);

            _hasToken = false;
            Token = "";
            ExpiresText = "";
            _serverApproved = false;
            _serverState = "used";
            StopApprovalPolling();
            OnPropertyChanged(nameof(IsServerApproved), nameof(ServerStateText), nameof(ServerApprovalText));
            StatusText = reply.Message + (string.IsNullOrWhiteSpace(reply.PlainSha256)
                ? ""
                : " 明文 SHA-256：" + reply.PlainSha256);
            _host.ShowToast("脱密导出完成：" + reply.DestinationPath);
            await _host.RefreshSnapshotAsync().ConfigureAwait(true);
        }
        catch (Exception exception)
        {
            StatusText = "导出失败：" + exception.Message;
            _host.ShowToast(StatusText);
        }

        CommandManager.InvalidateRequerySuggested();
    }
}
