using System.IO;
using System.Security.Cryptography;
using System.Text;
using EncClicent.Contracts;
using EncClicent.Contracts.Models;
using EncClicent.Contracts.Util;

namespace EncClicent.Demo;

/// <summary>
/// 演示数据仓：一个“已经部署好、正在运行”的 EncVault 设备状态。
/// 之所以把它做成可变状态而不是静态样例，是因为演示模式下的用户操作
/// （新增应用、审批、改根目录、改配置）必须有真实合理的结果，
/// 不能只弹一个假提示。所有字段都按 Doc 12 的真实数据模型填写。
/// </summary>
internal sealed class DemoStore
{
    private readonly object _gate = new();
    private readonly DateTimeOffset _now = DateTimeOffset.UtcNow;

    public DemoStore()
    {
        Device = BuildDevice();
        Config = BuildConfig();
        DefaultApps = BuildDefaultApps();
        ManagedApps = BuildManagedApps();
        Approvals = BuildApprovals();
        ServerPolicy = BuildServerPolicy();
        Session = BuildSession();
        AuditEvents = new List<AuditEvent>();

        BuildInitialAudit();
        RebuildPolicy(writeAudit: false);
        BoxSweep = BuildBoxSweep();
    }

    public object Gate => _gate;

    public DeviceStatus Device { get; }

    public AgentConfig Config { get; }

    public List<DefaultAppView> DefaultApps { get; }

    public List<ManagedApp> ManagedApps { get; }

    public List<ApprovalRequest> Approvals { get; }

    public PolicySnapshot ServerPolicy { get; private set; }

    public LoginSession? Session { get; set; }

    public List<AuditEvent> AuditEvents { get; }

    public PolicyView Policy { get; private set; } = new();

    /// <summary>演示数据：盒子初始化/扫描状态。</summary>
    public BoxSweepView BoxSweep { get; private set; } = new();

    /// <summary>构造一次界面快照（最新审计在前，最多 200 条）。</summary>
    public DashboardSnapshot BuildSnapshot()
    {
        var audit = AuditEvents
            .OrderByDescending(e => e.Sequence)
            .Take(200)
            .ToList();

        var lastSequence = AuditEvents.Count == 0 ? 0 : AuditEvents[^1].Sequence;

        return new DashboardSnapshot
        {
            Status = Device,
            Policy = Policy,
            BoxSweep = BoxSweep,
            DefaultApps = new List<DefaultAppView>(DefaultApps),
            ManagedApps = new List<ManagedApp>(ManagedApps),
            Approvals = new List<ApprovalRequest>(Approvals),
            RecentFileOperations = BuildDemoFileOperations(),
            Config = Config,
            ServerPolicy = ServerPolicy,
            Server = BuildDemoServerView(),
            Session = Session,
            GeneratedUtc = DateTimeOffset.UtcNow,
            AgentVersion = ProductInfo.Version,
            RecentAudit = new AuditQueryResult
            {
                Events = audit,
                ChainState = AuditEvents.Count == 0 ? AuditChainState.Empty : AuditChainState.Valid,
                ChainMessage = AuditEvents.Count == 0
                    ? "还没有审计事件"
                    : $"已校验 {AuditEvents.Count} 条事件，哈希链完整，链头 #{lastSequence}",
                TotalScanned = AuditEvents.Count,
            },
        };
    }

    /// <summary>演示数据：服务端审计事件（供“最近服务器事件”表格展示）。</summary>
    private static ServerView BuildDemoServerView()
    {
        return new ServerView
        {
            Files = new List<ServerFileView>
            {
                new() { ServerFileId = "srv-7f3a1c", TargetPath = @"C:\testbox\合同-2026.docx", Mask = 3, State = "delivered", PlainSize = 18_432 },
                new() { ServerFileId = "srv-9b2e44", TargetPath = @"C:\testbox\设计图纸.dwg", Mask = 3, State = "delivered", PlainSize = 204_800 },
                new() { ServerFileId = "srv-2c8d10", TargetPath = @"C:\testbox\项目计划.xlsx", Mask = 3, State = "delivered", PlainSize = 9_728 },
                new() { ServerFileId = "srv-5a1f63", TargetPath = @"C:\testbox\只读合同.pdf", Mask = 1, State = "delivered", PlainSize = 33_200 },
                new() { ServerFileId = "srv-4e6b29", TargetPath = @"C:\testbox\财务数据.xlsx", Mask = 3, State = "delivered", PlainSize = 12_344 },
            },
            RecentAudit = new List<ServerAuditView>
            {
                new() { Type = "下发文件", Time = "2026-11-20 22:08:31", TargetPath = @"C:\testbox\合同-2026.docx", Status = 0 },
                new() { Type = "权限变更", Time = "2026-11-20 22:07:58", TargetPath = @"C:\testbox\设计图纸.dwg · mask 7", Status = 0 },
                new() { Type = "访问文件", Time = "2026-11-20 22:06:42", TargetPath = @"C:\testbox\报价单.xlsx", Status = 0 },
                new() { Type = "拒绝访问", Time = "2026-11-20 22:05:10", TargetPath = @"C:\testbox\财务数据.xlsx", Status = 5 },
                new() { Type = "删除文件", Time = "2026-11-20 22:04:03", TargetPath = @"C:\testbox\旧版方案.docx", Status = 0 },
                new() { Type = "下发文件", Time = "2026-11-20 22:02:47", TargetPath = @"C:\testbox\项目计划.xlsx", Status = 0 },
                new() { Type = "设备上线", Time = "2026-11-20 22:01:19", Path = "DESKTOP-MH1MNTP", Status = 0 },
                new() { Type = "策略更新", Time = "2026-11-20 21:59:52", Path = "policy v12", Status = 0 },
                new() { Type = "拒绝写入", Time = "2026-11-20 21:58:33", TargetPath = @"C:\testbox\只读合同.pdf", Status = 5 },
                new() { Type = "文件重命名", Time = "2026-11-20 21:57:08", TargetPath = @"C:\testbox\A1.enc", Status = 0 },
            },
        };
    }

    /// <summary>查询审计（类别 + 关键字），返回最新优先的过滤结果。</summary>
    public AuditQueryResult QueryAudit(AuditQuery query)
    {
        IEnumerable<AuditEvent> source = AuditEvents;

        if (query.Category is { } category)
        {
            source = source.Where(e => e.Category == category);
        }

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            var keyword = query.Search.Trim();
            source = source.Where(e =>
                e.Action.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                e.Target.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                e.Actor.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                e.Detail.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                e.Result.Contains(keyword, StringComparison.OrdinalIgnoreCase));
        }

        var events = source
            .OrderByDescending(e => e.Sequence)
            .Take(Math.Max(1, query.Take))
            .ToList();

        var last = AuditEvents.Count == 0 ? 0 : AuditEvents[^1].Sequence;

        return new AuditQueryResult
        {
            Events = events,
            ChainState = AuditEvents.Count == 0 ? AuditChainState.Empty : AuditChainState.Valid,
            ChainMessage = AuditEvents.Count == 0
                ? "还没有审计事件"
                : $"已校验 {AuditEvents.Count} 条事件，哈希链完整，链头 #{last}",
            TotalScanned = AuditEvents.Count,
        };
    }

    /// <summary>追加一条审计事件并维护哈希链。</summary>
    public AuditEvent AddAudit(
        AuditCategory category,
        string action,
        string actor,
        string target,
        string result,
        string detail,
        DateTimeOffset? timestamp = null)
    {
        var sequence = AuditEvents.Count == 0 ? 1 : AuditEvents[^1].Sequence + 1;
        var previousHash = AuditEvents.Count == 0 ? string.Empty : AuditEvents[^1].Hash;

        var auditEvent = new AuditEvent
        {
            Sequence = sequence,
            Id = Guid.NewGuid().ToString(),
            TimestampUtc = timestamp ?? DateTimeOffset.UtcNow,
            Category = category,
            Action = action,
            Actor = string.IsNullOrWhiteSpace(actor) ? "系统" : actor,
            DeviceId = Device.DeviceId,
            Target = target,
            Result = result,
            Detail = detail,
            PrevHash = previousHash,
        };

        auditEvent.Hash = ComputeHash(auditEvent);
        AuditEvents.Add(auditEvent);

        if (AuditEvents.Count > 500)
        {
            AuditEvents.RemoveRange(0, AuditEvents.Count - 500);
        }

        return auditEvent;
    }

    /// <summary>按当前配置重新渲染策略视图（根目录 + 可信镜像 + 版本 + 状态）。</summary>
    public void RebuildPolicy(bool writeAudit = true)
    {
        var roots = new List<BoxRootView>();
        foreach (var dosPath in Config.BoxRootDosPaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            roots.Add(new BoxRootView
            {
                DosPath = dosPath,
                DevicePath = ToDevicePath(dosPath),
                Enabled = true,
                Exists = true,
            });
        }

        var trusted = new List<TrustedImageView>();

        foreach (var app in DefaultApps.Where(a => a.Enabled))
        {
            foreach (var executable in app.Executables.Where(e => e.Exists))
            {
                trusted.Add(new TrustedImageView
                {
                    DosPath = executable.Path,
                    DevicePath = ToDevicePath(executable.Path),
                    AppName = app.DisplayName,
                    Source = "默认应用",
                });
            }
        }

        foreach (var app in ManagedApps.Where(a => a.Verdict == AppVerdict.Allow && a.IsActive))
        {
            trusted.Add(new TrustedImageView
            {
                DosPath = app.Identity.ImagePath,
                DevicePath = ToDevicePath(app.Identity.ImagePath),
                AppName = app.Identity.DisplayName,
                Source = "显式授权",
            });
        }

        Config.LocalPolicyVersion += 1;
        Config.LastPolicyPublishUtc = DateTimeOffset.UtcNow;
        BoxSweep = BuildBoxSweep();

        Policy = new PolicyView
        {
            Roots = roots,
            TrustedImages = trusted,
            PolicyFilePath = Config.PolicyFilePath,
            WrittenUtc = DateTimeOffset.UtcNow,
            State = PolicyApplyState.Written,
            Message = "策略文件已写入，EncService 正在运行，预计 1 秒内下发到驱动。",
            LocalVersion = Config.LocalPolicyVersion,
        };

        Device.PolicyFilePresent = true;
        Device.PolicyFileTimeUtc = Policy.WrittenUtc;

        if (writeAudit)
        {
            AddAudit(
                AuditCategory.Policy,
                "策略重新下发",
                Session?.UserName ?? "系统",
                $"策略 v{Policy.LocalVersion}",
                "成功",
                $"根目录 {roots.Count} 个，可信镜像 {trusted.Count} 个；policy.txt 已重写。");
        }
    }

    private BoxSweepView BuildBoxSweep()
    {
        var roots = Config.BoxRootDosPaths.Count;

        return new BoxSweepView
        {
            State = roots == 0 ? BoxSweepState.Closed : BoxSweepState.Active,
            Message = roots == 0
                ? "当前没有保护根目录，盒子未开启（演示数据）。"
                : "盒子初始化完成：除 PE 外盒内文件均为密文（演示数据）。",
            RootCount = roots,
            TotalFiles = roots == 0 ? 0 : 12,
            ScannedFiles = roots == 0 ? 0 : 12,
            ConvertedFiles = roots == 0 ? 0 : 3,
            EncryptedFiles = roots == 0 ? 0 : 8,
            PeFiles = roots == 0 ? 0 : 1,
            UpdatedUtc = DateTimeOffset.UtcNow,
        };
    }

    /// <summary>下一个决策 ID（演示用，格式与真实服务端一致）。</summary>
    public string NextDecisionId() =>
        $"dec-{DateTimeOffset.UtcNow:yyyyMMdd}-{Random.Shared.Next(0x1000, 0xFFFF):X4}";

    /// <summary>由路径生成一个稳定的演示身份（SHA-256 是真实的路径摘要，但并非文件内容摘要）。</summary>
    public static AppIdentity BuildIdentity(string imagePath, AccessScope scope)
    {
        var normalized = imagePath.Trim();
        var fileName = Path.GetFileName(normalized);
        var product = Path.GetFileNameWithoutExtension(normalized);
        var sha = Sha256("demo-image:" + normalized.ToLowerInvariant());
        var signed = !fileName.Contains("disk-tool", StringComparison.OrdinalIgnoreCase);

        return new AppIdentity
        {
            Sha256 = sha,
            SignerThumbprint = signed ? Sha256("demo-signer:" + product).ToUpperInvariant()[..40] : string.Empty,
            SignerSubject = signed
                ? "CN=" + product + ", O=" + product + " Software, C=CN"
                : string.Empty,
            ProductName = product,
            ProductVersion = "1.0.0",
            Publisher = signed ? product + " Software" : "未知发布者",
            ImagePath = normalized,
            FileSize = 6_291_456,
            LastWriteTimeUtc = DateTimeOffset.UtcNow.AddDays(-12),
        };
    }

    /// <summary>计算审计事件哈希（与 Doc 12 描述一致：包含前一条哈希）。</summary>
    public static string ComputeHash(AuditEvent auditEvent)
    {
        var payload = string.Join(
            '|',
            auditEvent.Sequence,
            auditEvent.TimestampUtc.UtcDateTime.Ticks,
            auditEvent.Category,
            auditEvent.Action,
            auditEvent.Actor,
            auditEvent.DeviceId,
            auditEvent.Target,
            auditEvent.Result,
            auditEvent.Detail,
            auditEvent.PrevHash);

        return Sha256(payload);
    }

    /// <summary>SHA-256 十六进制（小写）。</summary>
    public static string Sha256(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    /// <summary>DOS 路径 → 驱动用的 NT 设备路径；本机解析失败时退化为演示映射。</summary>
    public static string ToDevicePath(string dosPath)
    {
        if (PolicyPath.TryToDevicePath(dosPath, out var devicePath, out _))
        {
            return devicePath;
        }

        if (string.IsNullOrWhiteSpace(dosPath) || dosPath.Length < 2 || dosPath[1] != ':')
        {
            return dosPath;
        }

        var volume = char.ToUpperInvariant(dosPath[0]) switch
        {
            'C' => 3,
            'D' => 5,
            'E' => 6,
            _ => 7,
        };

        return $@"\Device\HarddiskVolume{volume}" + dosPath[2..];
    }

    private DeviceStatus BuildDevice() => new()
    {
        DeviceId = "a7f3c9e2-4b18-4d5a-9c61-2e8f0b7d3a54",
        DeviceName = "DESKTOP-MH1MNTP",
        OsDescription = "Windows 11 企业版 24H2（Build 26100.1742）",
        AgentVersion = ProductInfo.Version,
        ProbedUtc = _now,
        DriverInstalled = true,
        DriverRunning = true,
        DriverStateText = "SERVICE_RUNNING",
        KeyServiceRunning = true,
        KeyServiceProcessId = 4832,
        PolicyFilePresent = true,
        PolicyFileTimeUtc = _now.AddMinutes(-28),
        ServerReachable = true,
        ServerMode = ServerMode.Mock,
        ServerEndpoint = "",
        AgentMode = "console",
        CallerIsAdmin = true,
        DataDirectory = @"C:\ProgramData\EncVault\client",
        PipeName = ProductInfo.DefaultPipeName,
        ProtectionArmed = true,
        ProtectionManaged = true,
        ProtectionMessage = "盒子已解锁：驱动运行中，密钥服务运行中（PID 4832）。",
    };

    private AgentConfig BuildConfig() => new()
    {
        TenantId = "acme",
        DeviceId = "a7f3c9e2-4b18-4d5a-9c61-2e8f0b7d3a54",
        DeviceName = "DESKTOP-MH1MNTP",
        ServerUrl = "",
        DevMode = true,
        OfflineTtlHours = 24,
        BoxRootDosPaths = new List<string> { @"C:\testbox", @"D:\机密资料" },
        ManagePolicyFile = true,
        PolicyFilePath = @"C:\ProgramData\EncVault\policy.txt",
        DataDirectory = @"C:\ProgramData\EncVault\client",
        PipeName = ProductInfo.DefaultPipeName,
        LocalPolicyVersion = 26,
        LastPolicyPublishUtc = _now.AddMinutes(-28),
        ServerMode = ServerMode.Mock,
    };

    private LoginSession BuildSession() => new()
    {
        UserName = "张伟",
        TenantId = "acme",
        Role = UserRole.Administrator,
        IsWindowsAdmin = true,
        LoginUtc = _now.AddMinutes(-56),
        DevMode = true,
        Message = "本地登录成功（演示数据模式，未接入 OIDC 服务端）",
    };

    private PolicySnapshot BuildServerPolicy() => new()
    {
        PolicyVersion = 27,
        TenantId = "acme",
        DeviceId = Device.DeviceId,
        DefaultAllowIds = new List<string> { "windows-notepad", "vscode", "wps-office" },
        DeniedSha256 = new List<string> { Sha256("demo-image:c:\\users\\张伟\\downloads\\disk-tool.exe") },
        IssuedUtc = _now.AddHours(-2),
        ExpiresUtc = _now.AddHours(22),
        OfflineTtlHours = 24,
        ServerSignature = "dev-mock:" + Sha256("policy-v27-acme").ToUpperInvariant()[..32],
        Issuer = "本地模拟服务（Phase A）",
        SignatureVerified = false,
    };

    private List<DefaultAppView> BuildDefaultApps() => new()
    {
        new DefaultAppView
        {
            Id = "windows-notepad",
            DisplayName = "记事本",
            Publisher = "Microsoft Corporation",
            Description = "Windows 11 内置文本编辑器。实际镜像位于 WindowsApps 包内，System32 的 notepad.exe 只是启动器。",
            SignerSubject = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            MinVersion = "11.0.0.0",
            PolicyMode = "signer+product+min_version",
            Enabled = true,
            InstallState = AppInstallState.Installed,
            Executables = new List<DefaultAppExecutable>
            {
                new()
                {
                    Path = @"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2405.13.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe",
                    Exists = true,
                    Role = "主程序",
                    Sha256 = Sha256("notepad-main"),
                    SignerSubject = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                    Version = "11.2405.13.0",
                },
                new()
                {
                    Path = @"C:\Windows\System32\notepad.exe",
                    Exists = true,
                    Role = "启动器",
                    Sha256 = Sha256("notepad-launcher"),
                    SignerSubject = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                    Version = "10.0.26100.1742",
                },
            },
        },
        new DefaultAppView
        {
            Id = "vscode",
            DisplayName = "Visual Studio Code",
            Publisher = "Microsoft Corporation",
            Description = "微软官方代码编辑器。默认条目覆盖主程序与内嵌 code.exe（CLI 辅助进程），按签名者 + 产品 + 最低版本放行。",
            SignerSubject = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            MinVersion = "1.90.0",
            PolicyMode = "signer+product+min_version",
            Enabled = true,
            InstallState = AppInstallState.Installed,
            Executables = new List<DefaultAppExecutable>
            {
                new()
                {
                    Path = @"C:\Program Files\Microsoft VS Code\Code.exe",
                    Exists = true,
                    Role = "主程序",
                    Sha256 = Sha256("vscode-main"),
                    SignerSubject = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                    Version = "1.95.3.0",
                },
                new()
                {
                    Path = @"C:\Program Files\Microsoft VS Code\resources\app\resources\win32\code.exe",
                    Exists = true,
                    Role = "辅助进程（CLI）",
                    Sha256 = Sha256("vscode-cli"),
                    SignerSubject = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                    Version = "1.95.3.0",
                },
            },
        },
        new DefaultAppView
        {
            Id = "wps-office",
            DisplayName = "WPS Office",
            Publisher = "珠海金山办公软件有限公司",
            Description = "WPS 文字 / 表格 / 演示。默认条目同时覆盖会打开文件的辅助进程：wpscloudsvr、wpscenter、ksolaunch。",
            SignerSubject = "CN=珠海金山办公软件有限公司, O=珠海金山办公软件有限公司, C=CN",
            MinVersion = "12.1.0",
            PolicyMode = "signer+product+min_version",
            Enabled = true,
            InstallState = AppInstallState.Installed,
            Executables = new List<DefaultAppExecutable>
            {
                new()
                {
                    Path = @"C:\Users\张伟\AppData\Local\Kingsoft\WPS Office\12.1.0.17827\office6\wps.exe",
                    Exists = true,
                    Role = "主程序",
                    Sha256 = Sha256("wps-main"),
                    SignerSubject = "CN=珠海金山办公软件有限公司, O=珠海金山办公软件有限公司, C=CN",
                    Version = "12.1.0.17827",
                },
                new()
                {
                    Path = @"C:\Users\张伟\AppData\Local\Kingsoft\WPS Office\12.1.0.17827\office6\wpscloudsvr.exe",
                    Exists = true,
                    Role = "辅助进程（云服务）",
                    Sha256 = Sha256("wps-cloud"),
                    SignerSubject = "CN=珠海金山办公软件有限公司, O=珠海金山办公软件有限公司, C=CN",
                    Version = "12.1.0.17827",
                },
                new()
                {
                    Path = @"C:\Users\张伟\AppData\Local\Kingsoft\WPS Office\12.1.0.17827\office6\wpscenter.exe",
                    Exists = true,
                    Role = "辅助进程（中心服务）",
                    Sha256 = Sha256("wps-center"),
                    SignerSubject = "CN=北京金山办公软件股份有限公司, O=北京金山办公软件股份有限公司, C=CN",
                    Version = "12.1.0.17827",
                },
                new()
                {
                    Path = @"C:\Users\张伟\AppData\Local\Kingsoft\WPS Office\12.1.0.17827\office6\ksolaunch.exe",
                    Exists = true,
                    Role = "辅助进程（启动器）",
                    Sha256 = Sha256("wps-launch"),
                    SignerSubject = "CN=珠海金山办公软件有限公司, O=珠海金山办公软件有限公司, C=CN",
                    Version = "12.1.0.17827",
                },
            },
        },
    };

    private List<ManagedApp> BuildManagedApps() => new()
    {
        CreateManagedApp(
            product: "7-Zip 文件管理器",
            imagePath: @"C:\Program Files\7-Zip\7zFM.exe",
            publisher: "Igor Pavlov",
            signer: "CN=Igor Pavlov, O=Igor Pavlov, C=US",
            scope: AccessScope.ReadWrite,
            source: AppSource.Explicit,
            verdict: AppVerdict.Allow,
            createdMinutesAgo: 620,
            expires: null,
            reason: "财务压缩包位于加密盒子内，需要直接读写归档。",
            operatorName: "张伟"),
        CreateManagedApp(
            product: "Everything 搜索",
            imagePath: @"C:\Program Files\Everything\Everything.exe",
            publisher: "voidtools",
            signer: "CN=voidtools, O=voidtools, C=AU",
            scope: AccessScope.ReadOnly,
            source: AppSource.Explicit,
            verdict: AppVerdict.Allow,
            createdMinutesAgo: 480,
            expires: _now.AddDays(12),
            reason: "只读检索加密目录里的文件名，不需要写回。",
            operatorName: "张伟"),
        CreateManagedApp(
            product: "WinRAR",
            imagePath: @"C:\Program Files\WinRAR\WinRAR.exe",
            publisher: "win.rar GmbH",
            signer: "CN=win.rar GmbH, O=win.rar GmbH, C=DE",
            scope: AccessScope.ReadWrite,
            source: AppSource.Explicit,
            verdict: AppVerdict.Allow,
            createdMinutesAgo: 430,
            expires: null,
            reason: "解压加密盒子内的技术资料。",
            operatorName: "张伟"),
        CreateManagedApp(
            product: "Notepad++",
            imagePath: @"C:\Program Files\Notepad++\notepad++.exe",
            publisher: "Don Ho",
            signer: "CN=Don Ho, O=Notepad++, C=US",
            scope: AccessScope.ReadOnly,
            source: AppSource.Explicit,
            verdict: AppVerdict.Allow,
            createdMinutesAgo: 360,
            expires: null,
            reason: "查看加密日志文件；禁止写回避免格式被误改。",
            operatorName: "张伟"),
        CreateManagedApp(
            product: "微信",
            imagePath: @"C:\Program Files\Tencent\WeChat\WeChat.exe",
            publisher: "深圳市腾讯计算机系统有限公司",
            signer: "CN=Tencent Technology (Shenzhen) Company Limited, O=Tencent Technology (Shenzhen) Company Limited, C=CN",
            scope: AccessScope.ReadWrite,
            source: AppSource.Temporary,
            verdict: AppVerdict.Allow,
            createdMinutesAgo: 210,
            expires: _now.AddDays(6),
            reason: "客户资料在加密目录，临时允许读写，6 天后到期。",
            operatorName: "张伟"),
        CreateManagedApp(
            product: "disk-tool",
            imagePath: @"C:\Users\张伟\Downloads\disk-tool.exe",
            publisher: "未知发布者",
            signer: string.Empty,
            scope: AccessScope.ReadWrite,
            source: AppSource.Explicit,
            verdict: AppVerdict.Deny,
            createdMinutesAgo: 118,
            expires: null,
            reason: "SHA-256 不在服务端允许列表，上传验证判定为高风险磁盘工具。",
            operatorName: "张伟"),
    };

    private ManagedApp CreateManagedApp(
        string product,
        string imagePath,
        string publisher,
        string signer,
        AccessScope scope,
        AppSource source,
        AppVerdict verdict,
        int createdMinutesAgo,
        DateTimeOffset? expires,
        string reason,
        string operatorName)
    {
        var identity = new AppIdentity
        {
            Sha256 = Sha256("managed:" + imagePath.ToLowerInvariant()),
            SignerThumbprint = string.IsNullOrEmpty(signer)
                ? string.Empty
                : Sha256("managed-signer:" + imagePath).ToUpperInvariant()[..40],
            SignerSubject = signer,
            ProductName = product,
            ProductVersion = "1.0.0",
            Publisher = publisher,
            ImagePath = imagePath,
            FileSize = Random.Shared.Next(4, 32) * 1_048_576L,
            LastWriteTimeUtc = _now.AddDays(-20),
        };

        return new ManagedApp
        {
            DecisionId = NextDecisionId(),
            Identity = identity,
            Verdict = verdict,
            Scope = scope,
            Source = source,
            CreatedUtc = _now.AddMinutes(-createdMinutesAgo),
            ExpiresUtc = expires,
            PolicyVersion = 26,
            Operator = operatorName,
            Reason = reason,
        };
    }

    private List<ApprovalRequest> BuildApprovals() => new()
    {
        new ApprovalRequest
        {
            RequestId = "req-20261024-0015",
            CreatedUtc = _now.AddMinutes(-6),
            UpdatedUtc = _now.AddMinutes(-1),
            Identity = new AppIdentity
            {
                Sha256 = Sha256("approval:logseq"),
                SignerThumbprint = Sha256("logseq-signer").ToUpperInvariant()[..40],
                SignerSubject = "CN=Logseq, O=Logseq, C=US",
                ProductName = "Logseq",
                ProductVersion = "0.10.9",
                Publisher = "Logseq",
                ImagePath = @"C:\Users\张伟\AppData\Local\Logseq\Logseq.exe",
                FileSize = 158_334_976,
                LastWriteTimeUtc = _now.AddDays(-2),
            },
            FilePath = @"C:\testbox\知识库\笔记.md",
            RequestedScope = AccessScope.ReadWrite,
            Reason = "团队知识库在加密目录，需要打开 Markdown 文件并保存。",
            State = ApprovalState.Uploading,
            StatusText = "正在上传样本（38%）",
            Progress = 38,
            ProcessId = "9314",
            ProcessStartKey = "0x91B7F42D",
        },
        new ApprovalRequest
        {
            RequestId = "req-20261024-0014",
            CreatedUtc = _now.AddMinutes(-18),
            UpdatedUtc = _now.AddMinutes(-3),
            Identity = new AppIdentity
            {
                Sha256 = Sha256("approval:figma"),
                SignerThumbprint = Sha256("figma-signer").ToUpperInvariant()[..40],
                SignerSubject = "CN=Figma, Inc., O=Figma, Inc., L=San Francisco, S=CA, C=US",
                ProductName = "Figma 桌面版",
                ProductVersion = "125.1.0",
                Publisher = "Figma, Inc.",
                ImagePath = @"C:\Users\张伟\AppData\Local\Figma\Figma.exe",
                FileSize = 126_811_136,
                LastWriteTimeUtc = _now.AddDays(-6),
            },
            FilePath = @"C:\testbox\设计\首页设计稿.fig",
            RequestedScope = AccessScope.ReadWrite,
            Reason = "设计稿存放在加密盒子内，需要直接打开 .fig 资源。",
            State = ApprovalState.PendingReview,
            StatusText = "服务端验证通过，等待管理员审批",
            Progress = 100,
            ProcessId = "8421",
            ProcessStartKey = "0x8A3C2E11",
        },
        new ApprovalRequest
        {
            RequestId = "req-20261024-0013",
            CreatedUtc = _now.AddMinutes(-42),
            UpdatedUtc = _now.AddMinutes(-9),
            Identity = new AppIdentity
            {
                Sha256 = Sha256("approval:postman"),
                SignerThumbprint = Sha256("postman-signer").ToUpperInvariant()[..40],
                SignerSubject = "CN=Postman, Inc., O=Postman, Inc., L=San Francisco, S=CA, C=US",
                ProductName = "Postman",
                ProductVersion = "11.20.0",
                Publisher = "Postman, Inc.",
                ImagePath = @"C:\Users\张伟\AppData\Local\Postman\Postman.exe",
                FileSize = 132_644_864,
                LastWriteTimeUtc = _now.AddDays(-4),
            },
            FilePath = @"C:\testbox\项目\api-spec.json",
            RequestedScope = AccessScope.ReadWrite,
            Reason = "接口联调文档放在加密目录，需要打开并保存 .json。",
            State = ApprovalState.Verifying,
            StatusText = "沙箱动态分析中（第 2 / 3 步）",
            Progress = 62,
        },
        new ApprovalRequest
        {
            RequestId = "req-20261024-0011",
            CreatedUtc = _now.AddHours(-3),
            UpdatedUtc = _now.AddMinutes(-130),
            Identity = new AppIdentity
            {
                Sha256 = Sha256("approval:typora"),
                SignerThumbprint = Sha256("typora-signer").ToUpperInvariant()[..40],
                SignerSubject = "CN=Typora, O=Typora, C=CN",
                ProductName = "Typora",
                ProductVersion = "1.9.5",
                Publisher = "Typora",
                ImagePath = @"C:\Program Files\Typora\Typora.exe",
                FileSize = 89_128_960,
                LastWriteTimeUtc = _now.AddDays(-32),
            },
            FilePath = @"D:\机密资料\文档\运维手册.md",
            RequestedScope = AccessScope.ReadWrite,
            Reason = "Markdown 运维手册需要在本机编辑并保存。",
            State = ApprovalState.Allowed,
            StatusText = "已允许（读写），决策已下发策略 v27",
            Progress = 100,
            DecisionId = "dec-20261024-0011",
            VerdictReason = "签名者与产品信息与官方发布一致，允许读写。",
            Operator = "张伟",
        },
    };

    private void BuildInitialAudit()
    {
        AddAudit(AuditCategory.Device, "驱动加载", "系统",
            "DrvEncVault.sys", "成功",
            "过滤驱动已附加到 2 个卷；altitude 145000；握手协议版本 3。",
            _now.AddMinutes(-150));

        AddAudit(AuditCategory.Device, "密钥服务启动", "系统",
            "EncService.exe（PID 4832）", "成功",
            "与驱动握手完成；主密钥由 DPAPI 保护，驱动侧不持有密钥明文。",
            _now.AddMinutes(-149));

        AddAudit(AuditCategory.Device, "盒子解锁", "系统",
            "客户端保护生命周期", "成功",
            "客户端登录后自动激活保护：驱动已加载、密钥服务已启动，盒子内的加密文件可正常访问。",
            _now.AddMinutes(-149));

        AddAudit(AuditCategory.Auth, "管理员登录", "张伟",
            "DESKTOP-MH1MNTP", "成功",
            "角色=管理员；租户=acme；本地登录（真实环境由 OIDC 服务端签发）。",
            _now.AddMinutes(-147));

        AddAudit(AuditCategory.Policy, "策略下发", "系统",
            "策略 v27", "成功",
            "根目录 2 个、可信镜像 8 个；EncService 已推送到驱动通信端口。",
            _now.AddMinutes(-146));

        AddAudit(AuditCategory.Policy, "新增保护根目录", "张伟",
            @"D:\机密资料", "成功",
            "策略 v26 → v27；policy.txt 重新渲染并下发。",
            _now.AddMinutes(-142));

        AddAudit(AuditCategory.FileAccess, "默认应用打开加密文件", "张伟",
            @"C:\testbox\财务\预算说明.docx", "成功",
            "进程=wps.exe；B 像视图；读写；脱密前不产生明文落盘。",
            _now.AddMinutes(-80));

        AddAudit(AuditCategory.AppApproval, "应用准入申请", "李娜",
            "Postman.exe", "待审批",
            @"申请范围=读写；触发文件 C:\testbox\项目\api-spec.json。",
            _now.AddMinutes(-52));

        AddAudit(AuditCategory.AppApproval, "样本上传", "自动验证",
            "Postman.exe（126.4 MB）", "成功",
            "SHA-256 已记录；静态检查通过；预签名 URL 直传对象存储。",
            _now.AddMinutes(-51));

        AddAudit(AuditCategory.FileAccess, "未知应用打开被拒绝", "张伟",
            "disk-tool.exe → " + @"C:\testbox\合同\保密协议.docx", "拒绝",
            "驱动返回 ACCESS_DENIED；已上报应用准入申请（PID 7712）。",
            _now.AddMinutes(-38));

        AddAudit(AuditCategory.AppApproval, "应用审批：拒绝", "张伟",
            "disk-tool.exe", "拒绝",
            "理由：SHA-256 不在允许列表，上传验证判定为高风险磁盘工具。",
            _now.AddMinutes(-30));

        AddAudit(AuditCategory.AppApproval, "应用审批：允许", "张伟",
            "Typora.exe", "允许",
            "决策 dec-20261024-0011；范围=读写；已下发策略 v27。",
            _now.AddMinutes(-26));

        AddAudit(AuditCategory.FileAccess, "默认应用打开加密文件", "张伟",
            @"C:\testbox\财务\预算说明.docx", "成功",
            "进程=Notepad.exe；B 像视图；打开时长 38 秒。",
            _now.AddMinutes(-15));

        AddAudit(AuditCategory.AppApproval, "应用准入申请", "李娜",
            "Figma.exe", "待审批",
            "申请范围=读写；等待管理员审批。",
            _now.AddMinutes(-4));
    }

    private List<BoxFileOperationEvent> BuildDemoFileOperations()
    {
        return new List<BoxFileOperationEvent>
        {
            new()
            {
                Sequence = 108,
                TimestampUtc = _now.AddSeconds(-18),
                ProcessName = "notepad.exe",
                ProcessId = 5412,
                ProcessPath = @"C:\Windows\System32\notepad.exe",
                Trusted = true,
                Operation = BoxFileOperationKind.Read,
                Result = BoxFileOperationResult.Allow,
                Encryption = BoxFileEncryptionState.Encrypted,
                Path = @"C:\testbox\财务\预算说明.docx",
                Note = "受信进程读取盒内密文",
            },
            new()
            {
                Sequence = 107,
                TimestampUtc = _now.AddMinutes(-2),
                ProcessName = "cmd.exe",
                ProcessId = 3288,
                ProcessPath = @"C:\Windows\System32\cmd.exe",
                Trusted = true,
                Operation = BoxFileOperationKind.Write,
                Result = BoxFileOperationResult.Allow,
                Encryption = BoxFileEncryptionState.Plaintext,
                Path = @"C:\testbox\新建文本.txt",
                Note = "首次写入，等待驱动加密",
            },
            new()
            {
                Sequence = 106,
                TimestampUtc = _now.AddMinutes(-6),
                ProcessName = "explorer.exe",
                ProcessId = 2080,
                ProcessPath = @"C:\Windows\explorer.exe",
                Trusted = false,
                Operation = BoxFileOperationKind.Delete,
                Result = BoxFileOperationResult.Deny,
                Encryption = BoxFileEncryptionState.Encrypted,
                Path = @"C:\testbox\财务\合同.pdf",
                Status = 0xC0000022,
                Note = "文件规则禁止删除",
            },
            new()
            {
                Sequence = 105,
                TimestampUtc = _now.AddMinutes(-9),
                ProcessName = "powershell.exe",
                ProcessId = 7716,
                ProcessPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Trusted = false,
                Operation = BoxFileOperationKind.Rename,
                Result = BoxFileOperationResult.Deny,
                Encryption = BoxFileEncryptionState.Plaintext,
                Path = @"C:\testbox\草稿.txt",
                PreviousPath = @"C:\testbox\旧草稿.txt",
                Status = 0xC0000022,
                Note = "文件规则禁止改名",
            },
        };
    }
}
