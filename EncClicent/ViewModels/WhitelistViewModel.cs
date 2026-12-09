using System.Collections.ObjectModel;
using System.Windows.Input;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Services;

namespace EncClicent.ViewModels;

/// <summary>
/// 进程白名单申请页。
///
/// 服务端是白名单唯一权威：本页只展示当前生效的 trusted 进程并提交"新增申请"。
/// 申请由 Agent 计算镜像 AppIdentity（SHA-256/签名者/版本）后登记审批；
/// 管理员审批后签名下发。客户端不能自批。
/// </summary>
public sealed class WhitelistViewModel : PageViewModel
{
    private readonly IAgentClient _client;
    private readonly IPageHost _host;
    private string _imagePath = "";
    private string _reason = "界面白名单申请";
    private string _statusText = "";
    private bool _isBusy;

    public WhitelistViewModel(IAgentClient client, IPageHost host)
    {
        _client = client;
        _host = host;

        Processes = new ObservableCollection<WhitelistProcessItem>();
        BrowseCommand = new RelayCommand(Browse);
        SubmitCommand = new AsyncRelayCommand(SubmitAsync, CanSubmit);
    }

    /// <inheritdoc />
    public override string Key => "whitelist";

    /// <summary>当前生效的白名单进程（来自快照的 Policy.TrustedImages）。</summary>
    public ObservableCollection<WhitelistProcessItem> Processes { get; }

    /// <summary>白名单申请及其各自进度（2026-11-15 需求）。</summary>
    public ObservableCollection<WhitelistRequestView> Requests { get; } = new();

    /// <summary>申请条数。</summary>
    public int RequestCount => Requests.Count;

    /// <summary>是否有申请记录。</summary>
    public bool HasRequests => Requests.Count > 0;

    /// <summary>白名单进程数。</summary>
    public int ProcessCount => Processes.Count;

    /// <summary>是否有白名单进程可展示。</summary>
    public bool HasProcesses => Processes.Count > 0;

    /// <summary>待申请的进程镜像路径。</summary>
    public string ImagePath
    {
        get => _imagePath;
        set
        {
            if (SetProperty(ref _imagePath, value))
            {
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    /// <summary>申请理由。</summary>
    public string Reason
    {
        get => _reason;
        set => SetProperty(ref _reason, value);
    }

    /// <summary>提交状态/结果。</summary>
    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    /// <summary>提交忙碌态。</summary>
    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    /// <summary>浏览选择 exe。</summary>
    public RelayCommand BrowseCommand { get; }

    /// <summary>提交白名单申请。</summary>
    public AsyncRelayCommand SubmitCommand { get; }

    /// <summary>用最新快照刷新白名单列表。</summary>
    public void Apply(DashboardSnapshot snapshot)
    {
        Processes.Clear();

        //
        // 服务端是白名单唯一权威：server 模式下驱动只认服务端 policy 的
        // trusted 列表，本地 Agent 渲染的 policy.txt 不会被推送。因此服务器
        // 在线时页面必须显示服务端列表；只有未配置/不可达时才回退本地缓存。
        //
        if (snapshot.Server.IsOnline)
        {
            foreach (var path in snapshot.Server.TrustedPaths)
            {
                if (string.IsNullOrWhiteSpace(path))
                {
                    continue;
                }

                var processName = System.IO.Path.GetFileName(path);

                Processes.Add(new WhitelistProcessItem(
                    string.IsNullOrWhiteSpace(processName) ? path : processName,
                    string.IsNullOrWhiteSpace(processName) ? path : processName,
                    path,
                    path,
                    "服务端下发"));
            }
        }
        else if (snapshot.Server.IsConfigured)
        {
            //
            // Configured but unreachable: keep the last server trusted list
            // visible, but paint every row red. Never fall back to the local
            // Agent cache - that is not what the driver is enforcing.
            //
            foreach (var path in snapshot.Server.TrustedPaths)
            {
                if (string.IsNullOrWhiteSpace(path))
                {
                    continue;
                }

                var processName = System.IO.Path.GetFileName(path);

                Processes.Add(new WhitelistProcessItem(
                    string.IsNullOrWhiteSpace(processName) ? path : processName,
                    string.IsNullOrWhiteSpace(processName) ? path : processName,
                    path,
                    path,
                    "服务端缓存（断线）",
                    disconnected: true));
            }
        }
        else
        {
            foreach (var trusted in snapshot.Policy.TrustedImages)
            {
                var processName = string.IsNullOrWhiteSpace(trusted.DosPath)
                    ? trusted.AppName
                    : System.IO.Path.GetFileName(trusted.DosPath);

                Processes.Add(new WhitelistProcessItem(
                    string.IsNullOrWhiteSpace(processName) ? trusted.AppName : processName,
                    trusted.AppName,
                    trusted.DosPath,
                    trusted.DevicePath,
                    string.IsNullOrWhiteSpace(trusted.Source) ? "本地缓存" : trusted.Source));
            }
        }

        OnPropertyChanged(nameof(ProcessCount), nameof(HasProcesses));

        // 申请进度：每次快照刷新都重新拉取。
        _ = LoadRequestsAsync();
    }

    /// <summary>拉取本机登记的白名单申请及每个申请的进度。</summary>
    public async Task LoadRequestsAsync()
    {
        try
        {
            var requests = await _client.GetWhitelistRequestsAsync(CancellationToken.None).ConfigureAwait(true);

            Requests.Clear();

            foreach (var request in requests)
            {
                Requests.Add(request);
            }

            OnPropertyChanged(nameof(RequestCount), nameof(HasRequests));
        }
        catch
        {
            // 进度加载失败不阻塞页面；下一次快照刷新会重试。
        }
    }

    private void Browse()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择要申请的进程镜像",
            Filter = "程序镜像 (*.exe)|*.exe",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (dialog.ShowDialog() == true)
        {
            ImagePath = dialog.FileName;
        }
    }

    private bool CanSubmit() => !IsBusy && !string.IsNullOrWhiteSpace(ImagePath);

    private async Task SubmitAsync()
    {
        var candidate = ImagePath.Trim();

        if (Processes.Any(item => string.Equals(
                item.DosPath, candidate, StringComparison.OrdinalIgnoreCase)))
        {
            StatusText = "该进程已经在服务端白名单中，无需重复申请。";
            _host.ShowToast("该进程已在白名单中");
            return;
        }

        if (Requests.Any(item => string.Equals(
                item.ImagePath, candidate, StringComparison.OrdinalIgnoreCase)))
        {
            StatusText = "该进程已有一条待审批申请，请等待服务端审核，不要重复提交。";
            _host.ShowToast("该进程已有待审批申请");
            return;
        }

        IsBusy = true;

        try
        {
            var reply = await _client.SubmitWhitelistRequestAsync(new SubmitWhitelistRequestPayload
            {
                ImagePath = ImagePath.Trim(),
                Reason = string.IsNullOrWhiteSpace(Reason) ? "界面白名单申请" : Reason.Trim(),
            }, CancellationToken.None).ConfigureAwait(true);

            var identity = reply.Identity;
            StatusText = reply.Message +
                         (string.IsNullOrWhiteSpace(identity.Sha256)
                             ? ""
                             : $"\n进程：{identity.DisplayName} · SHA-256 {identity.Sha256Short} · 签名者 {identity.SignerShort}");

            _host.ShowToast("白名单申请已提交，等待服务端审批。");
            await LoadRequestsAsync().ConfigureAwait(true);
        }
        catch (Exception exception)
        {
            StatusText = "提交失败：" + exception.Message;
            _host.ShowToast(StatusText);
        }
        finally
        {
            IsBusy = false;
        }
    }
}
