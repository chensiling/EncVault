using System.Diagnostics;
using System.IO;
using System.Text;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Services;
using EncClicent.ViewModels;

namespace EncClicent.Diagnostics;

/// <summary>
/// 保护生命周期自检（<c>EncClicent.exe --lifecycle-selftest</c>）。
///
/// 为什么要有它：生命周期依赖真实 Agent + 驱动 + EncService，主机上跑不了真实链路；
/// 但“登录后必须激活一次、注销/退出必须停用一次、重复调用要跳过、演示模式绝不碰
/// 真实 Agent、失败要保留真实原因、停用超时不能卡住退出”这些是纯客户端契约，
/// 可以用记录型替身（RecordingAgentClient）在几秒内断言，无需管理员/驱动。
///
/// 真实链路（装驱动、起 EncService、锁盒后 fail closed）仍需在验收 VM 里验证。
/// </summary>
public static class ProtectionLifecycleSelfTest
{
    private const string LogFileName = "lifecycle-selftest.log";

    /// <summary>跑完整自检，返回进程退出码（0 = 全 PASS）。</summary>
    public static async Task<int> RunAsync()
    {
        ConsoleBridge.AttachParentConsole();

        var report = new StringBuilder();
        var passed = 0;
        var failed = 0;

        void Check(string name, bool ok, string detail = "")
        {
            if (ok)
            {
                passed++;
                Emit(report, "PASS  " + name + (string.IsNullOrWhiteSpace(detail) ? "" : " · " + detail));
            }
            else
            {
                failed++;
                Emit(report, "FAIL  " + name + (string.IsNullOrWhiteSpace(detail) ? "" : " · " + detail));
            }
        }

        Emit(report, "EncVault 客户端保护生命周期自检");
        Emit(report, "（使用记录型 Agent 替身，不连接真实 Agent；真实驱动链路需在验收 VM 验证）");
        Emit(report, new string('-', 78));

        var options = AppOptions.Parse(Array.Empty<string>());

        // ---------- 1. 真实模式：登录激活一次、重复激活跳过 ----------
        var client = new RecordingAgentClient();
        var state = new AppState(options, client, isDemo: false)
        {
            Session = new LoginSession
            {
                UserName = "selftest-admin",
                TenantId = "selftest",
                Role = UserRole.Administrator,
                IsWindowsAdmin = true,
            },
        };

        var lifecycle = state.Protection;
        Check("真实 Agent 模式可被识别", lifecycle.IsRealAgent, lifecycle.ModeText);

        var firstActivate = await lifecycle.ActivateAsync();
        Check(
            "登录成功 → 调用一次 ActivateProtection（解锁盒子）",
            client.ActivateCalls == 1 && lifecycle.Armed && firstActivate is { Armed: true },
            $"ActivateCalls={client.ActivateCalls}, Armed={lifecycle.Armed}, State={lifecycle.State}");

        Check(
            "激活结果被记录为“已解锁”并带可读说明",
            lifecycle.State == ProtectionLifecycleState.Armed && !string.IsNullOrWhiteSpace(lifecycle.Message),
            lifecycle.Message);

        await lifecycle.ActivateAsync();
        Check(
            "重复激活被跳过（不会重复调用 Agent）",
            client.ActivateCalls == 1,
            $"ActivateCalls={client.ActivateCalls}");

        // ---------- 2. 注销/退出：停用一次、重复停用跳过 ----------
        var firstDeactivate = await lifecycle.DeactivateAsync(ProtectionLifecycle.DeactivationTimeout);
        Check(
            "注销/退出 → 调用一次 DeactivateProtection（锁定盒子）",
            client.DeactivateCalls == 1 &&
            !lifecycle.Armed &&
            lifecycle.State == ProtectionLifecycleState.Locked &&
            firstDeactivate is { Success: true, Armed: false },
            $"DeactivateCalls={client.DeactivateCalls}, Armed={lifecycle.Armed}, State={lifecycle.State}");

        Check("锁定结果被记录为“已锁定”并带可读说明",
            lifecycle.LastDeactivateSucceeded && !string.IsNullOrWhiteSpace(lifecycle.Message),
            lifecycle.Message);

        await lifecycle.DeactivateAsync(ProtectionLifecycle.DeactivationTimeout);
        Check(
            "重复停用被跳过（App.OnExit 兜底不会二次调用 Agent）",
            client.DeactivateCalls == 1,
            $"DeactivateCalls={client.DeactivateCalls}");

        // ---------- 3. 第二次会话：可以重新解锁，退出路径同步停用 ----------
        await lifecycle.ActivateAsync();
        var rearmed = client.ActivateCalls == 2 && lifecycle.Armed;
        Check("注销后重新登录 → 可以再次解锁（不是一次性的）", rearmed,
            $"ActivateCalls={client.ActivateCalls}, Armed={lifecycle.Armed}");

        var blockingOk = lifecycle.DeactivateBlocking(ProtectionLifecycle.DeactivationTimeout, out var blockingMessage);
        Check(
            "主窗口关闭 / App.OnExit → DeactivateBlocking 完成停用",
            blockingOk && client.DeactivateCalls == 2 && !lifecycle.Armed,
            $"DeactivateCalls={client.DeactivateCalls}, Armed={lifecycle.Armed}, Message={blockingMessage}");

        var secondBlocking = lifecycle.DeactivateBlocking(ProtectionLifecycle.DeactivationTimeout, out _);
        Check(
            "已停用后 App.OnExit 兜底只跳过、不重复调用 Agent",
            secondBlocking && client.DeactivateCalls == 2,
            $"DeactivateCalls={client.DeactivateCalls}");

        // ---------- 4. 演示/截图模式：绝不调用真实 Agent ----------
        var demoClient = new DemoAgentClient();
        var demoState = new AppState(options, demoClient, isDemo: true);
        var demoLifecycle = demoState.Protection;

        var demoActivate = await demoLifecycle.ActivateAsync();
        var demoDeactivate = await demoLifecycle.DeactivateAsync(ProtectionLifecycle.DeactivationTimeout);

        Check(
            "演示模式跳过 Activate/Deactivate（不连接真实 Agent）",
            demoActivate is null && demoDeactivate is null && !demoLifecycle.IsRealAgent &&
            demoLifecycle.State == ProtectionLifecycleState.Demo,
            demoLifecycle.Message);

        var demoSnapshot = await demoClient.GetSnapshotAsync(CancellationToken.None);
        Check(
            "演示数据自带 ProtectionArmed/ProtectionMessage（界面像真实部署）",
            demoSnapshot.Status.ProtectionArmed && !string.IsNullOrWhiteSpace(demoSnapshot.Status.ProtectionMessage),
            demoSnapshot.Status.ProtectionMessage);

        var demoActivateReply = await demoClient.ActivateProtectionAsync(
            new ProtectionActionRequest { OperatorName = "selftest" }, CancellationToken.None);
        var demoLockedReply = await demoClient.DeactivateProtectionAsync(
            new ProtectionActionRequest { OperatorName = "selftest" }, CancellationToken.None);
        var demoLockedSnapshot = await demoClient.GetSnapshotAsync(CancellationToken.None);

        Check(
            "演示替身的 Activate/Deactivate 返回模拟成功并更新内存快照",
            demoActivateReply is { Success: true, Armed: true } &&
            demoLockedReply is { Success: true, Armed: false } &&
            !demoLockedSnapshot.Status.ProtectionArmed &&
            !demoLockedSnapshot.Status.KeyServiceRunning,
            demoLockedReply.Message);

        // ---------- 5. 激活失败：保留真实原因，不伪造成功 ----------
        var failClient = new RecordingAgentClient
        {
            ActivateFailure = "驱动未安装：找不到 DrvEncVault.sys（请检查 AgentConfig.DriverSysPath）",
        };
        var failState = new AppState(options, failClient, isDemo: false)
        {
            Session = new LoginSession { UserName = "selftest-admin" },
        };

        var failLifecycle = failState.Protection;
        var failReply = await failLifecycle.ActivateAsync();

        Check(
            "激活失败 → 状态 Failed、Armed=false，并保留 Agent 给的真实原因",
            failReply is { Success: false, Armed: false } &&
            !failLifecycle.Armed &&
            failLifecycle.State == ProtectionLifecycleState.Failed &&
            (failLifecycle.LastFailure ?? "").Contains("驱动未安装", StringComparison.Ordinal),
            failLifecycle.LastFailure ?? "(无)");

        // ---------- 6. 停用超时：最多等 2~3 秒，不卡住退出 ----------
        var slowClient = new RecordingAgentClient { DeactivateDelay = TimeSpan.FromSeconds(8) };
        var slowState = new AppState(options, slowClient, isDemo: false)
        {
            Session = new LoginSession { UserName = "selftest-admin" },
        };

        var slowLifecycle = slowState.Protection;
        await slowLifecycle.ActivateAsync();

        var stopwatch = Stopwatch.StartNew();
        await slowLifecycle.DeactivateAsync(TimeSpan.FromMilliseconds(400));
        stopwatch.Stop();

        Check(
            "停用超时按预算返回（不无限等待）",
            stopwatch.Elapsed < TimeSpan.FromSeconds(3) &&
            (slowLifecycle.LastFailure ?? "").Contains("超时", StringComparison.Ordinal),
            $"耗时 {stopwatch.ElapsedMilliseconds} ms；{slowLifecycle.LastFailure}");

        var blockingStopwatch = Stopwatch.StartNew();
        var slowBlocking = slowLifecycle.DeactivateBlocking(TimeSpan.FromMilliseconds(400), out _);
        blockingStopwatch.Stop();

        Check(
            "退出路径同样不被超时卡住（失败只记录，不阻塞退出）",
            !slowBlocking && blockingStopwatch.Elapsed < TimeSpan.FromSeconds(3),
            $"耗时 {blockingStopwatch.ElapsedMilliseconds} ms");

        // ---------- 7. 客户端日志（退出后可直接查看真实原因） ----------
        var logText = "";
        try
        {
            logText = File.Exists(ClientLog.LogFilePath) ? File.ReadAllText(ClientLog.LogFilePath) : "";
        }
        catch
        {
            // 读不到日志时下面断言会失败并打印路径。
        }

        Check(
            "生命周期写入客户端日志（含 activate/deactivate 记录）",
            logText.Contains("ActivateProtection", StringComparison.Ordinal) &&
            logText.Contains("DeactivateProtection", StringComparison.Ordinal),
            ClientLog.LogFilePath);

        // ---------- 8. B13 UI 脱密 ViewModel（不连接真实 Agent/驱动） ----------
        var decryptClient = new RecordingAgentClient();
        var decryptHost = new DecryptTestHost();
        var decryptPage = new DecryptViewModel(decryptClient, decryptHost)
        {
            SourcePath = @"C:\testbox\hello.enc",
            DestinationPath = @"C:\testbox-out\hello-ui.txt",
            Reason = "selftest",
        };

        decryptPage.RequestCommand.Execute(null);
        await Task.Delay(100).ConfigureAwait(true);
        Check(
            "UI 脱密：申请一次性 token 后显示 token/有效期",
            decryptClient.DecryptRequestCalls == 1 &&
            decryptPage.Token.Length == 64 &&
            decryptPage.ExpiresText != "—",
            $"calls={decryptClient.DecryptRequestCalls}, tokenLen={decryptPage.Token.Length}, expires={decryptPage.ExpiresText}");

        decryptPage.ExportCommand.Execute(null);
        await Task.Delay(100).ConfigureAwait(true);
        Check(
            "UI 脱密：导出后清空 token、刷新快照并显示结果",
            decryptClient.DecryptExportCalls == 1 &&
            decryptPage.Token.Length == 0 &&
            decryptHost.RefreshCalls == 1 &&
            !string.IsNullOrWhiteSpace(decryptPage.StatusText),
            $"calls={decryptClient.DecryptExportCalls}, token='{decryptPage.Token}', refresh={decryptHost.RefreshCalls}, status={decryptPage.StatusText}");

        // ---------- 8b. UI 白名单申请页 ----------
        var whitelistClient = new RecordingAgentClient();
        var whitelistHost = new DecryptTestHost();
        var whitelistPage = new WhitelistViewModel(whitelistClient, whitelistHost)
        {
            ImagePath = @"C:\Windows\notepad.exe",
            Reason = "selftest",
        };

        whitelistPage.SubmitCommand.Execute(null);
        await Task.Delay(100).ConfigureAwait(true);
        Check(
            "UI 白名单：提交申请后显示请求 ID 与镜像身份",
            whitelistClient.WhitelistRequestCalls == 1 &&
            whitelistPage.StatusText.Contains("wl-selftest", StringComparison.Ordinal) &&
            whitelistPage.StatusText.Contains("SHA-256", StringComparison.Ordinal),
            $"calls={whitelistClient.WhitelistRequestCalls}, status={whitelistPage.StatusText}");

        await whitelistPage.LoadRequestsAsync();
        Check(
            "UI 白名单：每个申请独立显示进度",
            whitelistPage.Requests.Count == 1 &&
            whitelistPage.Requests[0].StageText.Contains("1/4", StringComparison.Ordinal),
            $"requests={whitelistPage.Requests.Count}, stage={(whitelistPage.Requests.Count > 0 ? whitelistPage.Requests[0].StageText : "")}");
        // ---------- 汇总 ----------
        Emit(report, new string('-', 78));
        var result = failed == 0
            ? $"LIFECYCLE SELFTEST PASS {passed}/{passed}"
            : $"LIFECYCLE SELFTEST FAIL {failed} 项失败（PASS {passed} / {passed + failed}）";
        Emit(report, result);

        var logDirectory = Path.Combine(Path.GetTempPath(), "EncVault.Client");
        var logPath = Path.Combine(logDirectory, LogFileName);

        try
        {
            Directory.CreateDirectory(logDirectory);
            File.WriteAllText(logPath, report.ToString(), new UTF8Encoding(false));
            Emit(report, "自检日志：" + logPath);
        }
        catch
        {
            // 写不出日志不影响退出码。
        }

        return failed == 0 ? 0 : 2;
    }

    private static void Emit(StringBuilder report, string line)
    {
        report.AppendLine(line);

        try
        {
            Console.WriteLine(line);
        }
        catch
        {
            // 无控制台时只写日志。
        }
    }

    /// <summary>
    /// 记录型 Agent 替身：只实现生命周期用到的两个命令，其余命令抛异常，
    /// 保证自检失败时能马上看出“生命周期调用了不该调用的东西”。
    /// </summary>
    private sealed class RecordingAgentClient : IAgentClient
    {
        public int ActivateCalls { get; private set; }

        public int DeactivateCalls { get; private set; }

        /// <summary>非空时 ActivateProtection 返回该失败原因（模拟驱动缺失/非管理员）。</summary>
        public string? ActivateFailure { get; init; }

        /// <summary>停用前的人为延迟（模拟 Agent 卡住 / 服务停止慢）。</summary>
        public TimeSpan DeactivateDelay { get; init; } = TimeSpan.Zero;

        public string DisplayName => "记录型 Agent 替身";

        public bool IsDemo => false;

        public Task<PingReply> PingAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new PingReply());

        public Task<LoginSession> LoginAsync(LoginRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(new LoginSession { UserName = request.UserName, TenantId = request.TenantId, Role = request.Role });

        public Task LogoutAsync(string? userName, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task<DashboardSnapshot> GetSnapshotAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new DashboardSnapshot());

        public Task<AuditQueryResult> QueryAuditAsync(AuditQuery query, CancellationToken cancellationToken) =>
            Task.FromResult(new AuditQueryResult());

        public Task<CreateApprovalReply> CreateApprovalAsync(CreateApprovalPayload payload, CancellationToken cancellationToken) =>
            Unsupported<CreateApprovalReply>();

        public Task<DecideApprovalReply> DecideApprovalAsync(DecideApprovalPayload payload, CancellationToken cancellationToken) =>
            Unsupported<DecideApprovalReply>();

        public Task<CancelApprovalReply> CancelApprovalAsync(CancelApprovalPayload payload, CancellationToken cancellationToken) =>
            Unsupported<CancelApprovalReply>();

        public Task<AddManagedAppReply> AddManagedAppAsync(AddManagedAppPayload payload, CancellationToken cancellationToken) =>
            Unsupported<AddManagedAppReply>();

        public Task<RemoveManagedAppReply> RemoveManagedAppAsync(RemoveManagedAppPayload payload, CancellationToken cancellationToken) =>
            Unsupported<RemoveManagedAppReply>();

        public Task<SetBoxRootsReply> SetBoxRootsAsync(SetBoxRootsPayload payload, CancellationToken cancellationToken) =>
            Unsupported<SetBoxRootsReply>();



        public Task<SetPreferencesReply> SetPreferencesAsync(SetPreferencesPayload payload, CancellationToken cancellationToken) =>
            Unsupported<SetPreferencesReply>();

        public Task<RefreshPolicyReply> RefreshPolicyAsync(CancellationToken cancellationToken) =>
            Unsupported<RefreshPolicyReply>();

        public Task<ProtectionActionReply> ActivateProtectionAsync(
            ProtectionActionRequest request,
            CancellationToken cancellationToken)
        {
            ActivateCalls++;

            var status = new DeviceStatus
            {
                DeviceName = "SELFTEST-DEVICE",
                DriverInstalled = true,
                DriverRunning = true,
                DriverStateText = "SERVICE_RUNNING",
                KeyServiceRunning = true,
                KeyServiceProcessId = 4242,
                ProtectionManaged = true,
                ProtectionArmed = ActivateFailure is null,
                ProtectionMessage = ActivateFailure ?? "盒子已解锁：驱动运行中，密钥服务运行中。",
            };

            return Task.FromResult(new ProtectionActionReply
            {
                Success = ActivateFailure is null,
                Armed = ActivateFailure is null,
                Message = ActivateFailure ?? "盒子已解锁：驱动运行中，密钥服务运行中。",
                Status = status,
                Policy = new PolicyView { LocalVersion = 1 },
            });
        }

        public async Task<ProtectionActionReply> DeactivateProtectionAsync(
            ProtectionActionRequest request,
            CancellationToken cancellationToken)
        {
            DeactivateCalls++;

            if (DeactivateDelay > TimeSpan.Zero)
            {
                await Task.Delay(DeactivateDelay, cancellationToken).ConfigureAwait(false);
            }

            return new ProtectionActionReply
            {
                Success = true,
                Armed = false,
                Message = "盒子已锁定：密钥服务已停止（自检替身）。",
                Status = new DeviceStatus { DriverInstalled = true, DriverRunning = true, ProtectionArmed = false },
                Policy = new PolicyView { LocalVersion = 1 },
            };
        }

        public Task<TestSessionReply> BeginTestSessionAsync(
            TestSessionRequest request,
            CancellationToken cancellationToken) =>
            Task.FromResult(new TestSessionReply
            {
                Active = true,
                SessionDirectory = "selftest-session",
                Message = "自检替身：ETL 已开始。",
            });

        public Task<TestSessionReply> EndTestSessionAsync(
            TestSessionRequest request,
            CancellationToken cancellationToken) =>
            Task.FromResult(new TestSessionReply
            {
                Active = false,
                SessionDirectory = "selftest-session",
                EtlPath = "selftest-session\\enc-selftest.etl",
                Message = "自检替身：ETL 已收尾。",
            });

        public Task<CreateDecryptRequestReply> CreateDecryptRequestAsync(
            CreateDecryptRequestPayload payload,
            CancellationToken cancellationToken)
        {
            DecryptRequestCalls++;
            return Task.FromResult(new CreateDecryptRequestReply
            {
                Token = new string('a', 64),
                ExpiresUnix = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
                SourcePath = payload.SourcePath,
                DestinationPath = payload.DestinationPath,
                Message = "selftest approval",
            });
        }

        public Task<GetServerDecryptRequestReply> GetServerDecryptRequestAsync(
            GetServerDecryptRequestPayload payload,
            CancellationToken cancellationToken)
            => Task.FromResult(new GetServerDecryptRequestReply
            {
                Request = new ServerDecryptRequestView
                {
                    RequestId = payload.RequestId,
                    State = "approved",
                },
                Message = "自检：已批准",
            });
        public Task<ExecuteDecryptExportReply> ExecuteDecryptExportAsync(
            ExecuteDecryptExportPayload payload,
            CancellationToken cancellationToken)
        {
            DecryptExportCalls++;
            return Task.FromResult(new ExecuteDecryptExportReply
            {
                Exported = true,
                SourcePath = payload.SourcePath,
                DestinationPath = payload.DestinationPath,
                PlainSha256 = new string('b', 64),
                Message = "selftest export ok",
            });
        }

        public int DecryptRequestCalls { get; private set; }

        public int DecryptExportCalls { get; private set; }

        /// <summary>白名单申请命令调用次数（UI 页面自检）。</summary>
        public int WhitelistRequestCalls { get; private set; }

        /// <summary>本地文件加密命令调用次数。</summary>


        public Task<IReadOnlyList<WhitelistRequestView>> GetWhitelistRequestsAsync(CancellationToken cancellationToken)
        {
            IReadOnlyList<WhitelistRequestView> requests = new List<WhitelistRequestView>
            {
                new()
                {
                    RequestId = "wl-selftest",
                    ProcessName = "notepad.exe",
                    DisplayName = "SelftestApp",
                    ImagePath = @"C:\Windows\notepad.exe",
                    Sha256Short = "cccccccccccccccc",
                    Reason = "selftest",
                    SubmittedUtc = DateTimeOffset.UtcNow,
                    State = "pending_server_review",
                    StateText = "等待服务端审批",
                    StageText = "第 1/4 步 · 等待服务端审批",
                    ProgressPercent = 25,
                },
            };

            return Task.FromResult(requests);
        }
        public Task<SubmitWhitelistRequestReply> SubmitWhitelistRequestAsync(
            SubmitWhitelistRequestPayload payload,
            CancellationToken cancellationToken)
        {
            WhitelistRequestCalls++;
            return Task.FromResult(new SubmitWhitelistRequestReply
            {
                RequestId = "wl-selftest",
                State = "pending_server_review",
                Identity = new AppIdentity
                {
                    ImagePath = payload.ImagePath,
                    Sha256 = new string('c', 64),
                    SignerThumbprint = new string('d', 40),
                    SignerSubject = "CN=Selftest Signer",
                    ProductName = "SelftestApp",
                    ProductVersion = "1.0.0.0",
                },
                Message = "白名单申请已登记（wl-selftest），等待服务端审批。",
            });
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

        private static Task<T> Unsupported<T>() =>
            Task.FromException<T>(new NotSupportedException("生命周期自检不应调用该命令。"));
    }

    /// <summary>脱密 ViewModel 自检的页面宿主替身：只记录刷新次数。</summary>
    private sealed class DecryptTestHost : IPageHost
    {
        public int RefreshCalls { get; private set; }

        public Task RefreshSnapshotAsync()
        {
            RefreshCalls++;
            return Task.CompletedTask;
        }

        public void ShowToast(string message)
        {
        }

        public void NavigateTo(string pageKey, int? tabIndex = null)
        {
        }

        public bool Confirm(string title, string message) => true;
    }
}
