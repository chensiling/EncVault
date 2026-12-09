using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>一条待下发给驱动的可信镜像候选（策略渲染输入）。</summary>
internal sealed class TrustedImageCandidate
{
    public string DosPath { get; init; } = "";

    public string AppName { get; init; } = "";

    public string Source { get; init; } = "";
}

/// <summary>
/// 默认应用目录（Doc 12.5.5）。MVP 用“本地模拟服务”扮演服务端策略快照：
/// 条目形状与真实服务端一致（<see cref="DefaultAppView"/>），所以接入服务端后
/// UI 不需要改。客户端不能编辑默认列表，只能展示；这是契约里 IsInstalled 的来源。
///
/// 解析的是“真实安装路径”，不是固定猜一个：
///  * 记事本：Win11 实际镜像是 WindowsApps\Microsoft.WindowsNotepad_*\Notepad\Notepad.exe，
///    不是 System32 的启动器（Doc 12.5.2 特别提醒过）；
///  * VS Code：用户级/机器级安装目录下的 Code.exe；
///  * WPS：office6 的 wps/et/wpp/wpspdf，以及实际会打开文件的
///    wpscloudsvr/wpscenter/ksolaunch 辅助进程。
/// </summary>
internal sealed class DefaultAppCatalog
{
    private static readonly TimeSpan ResolveLifetime = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ViewLifetime = TimeSpan.FromSeconds(10);

    private readonly AppIdentityFactory _identities;
    private readonly AgentLog _log;
    private readonly object _gate = new();

    private List<ResolvedApp>? _resolved;
    private DateTimeOffset _resolvedAt;
    private List<DefaultAppView>? _views;
    private DateTimeOffset _viewsAt;

    public DefaultAppCatalog(AppIdentityFactory identities, AgentLog log)
    {
        _identities = identities;
        _log = log;
    }

    /// <summary>默认应用 ID 列表（本地模拟服务策略快照的 default_allow 部分）。</summary>
    public IReadOnlyList<string> GetDefaultAllowIds() =>
        Resolve().Where(app => app.Template.Enabled).Select(app => app.Template.Id).ToList();

    /// <summary>供策略渲染用的可信镜像候选（只检查存在性，不算哈希，启动渲染要快）。</summary>
    public IReadOnlyList<TrustedImageCandidate> GetTrustedCandidates()
    {
        var candidates = new List<TrustedImageCandidate>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var app in Resolve().Where(item => item.Template.Enabled))
        {
            foreach (var executable in app.Template.Executables.Where(executable => executable.Exists))
            {
                if (!seen.Add(executable.Path))
                {
                    continue;
                }

                candidates.Add(new TrustedImageCandidate
                {
                    DosPath = executable.Path,
                    AppName = app.Template.DisplayName,
                    Source = "默认应用",
                });
            }
        }

        return candidates;
    }

    /// <summary>完整默认应用视图（含 SHA-256/签名者/版本），带缓存避免快照风暴。</summary>
    public IReadOnlyList<DefaultAppView> GetViews()
    {
        lock (_gate)
        {
            if (_views is not null && DateTimeOffset.UtcNow - _viewsAt < ViewLifetime)
            {
                return _views;
            }
        }

        var resolved = Resolve();
        var views = new List<DefaultAppView>(resolved.Count);

        foreach (var app in resolved)
        {
            var view = CloneView(app.Template);

            foreach (var executable in view.Executables)
            {
                if (!executable.Exists)
                {
                    continue;
                }

                if (_identities.TryCreate(executable.Path, out var identity, out var error))
                {
                    executable.Sha256 = identity.Sha256;
                    executable.SignerSubject = identity.SignerSubject;
                    executable.Version = identity.ProductVersion;
                    executable.Error = null;
                }
                else
                {
                    executable.Error = error;
                }
            }

            view.InstallState = ComputeInstallState(app, view);
            views.Add(view);
        }

        lock (_gate)
        {
            _views = views;
            _viewsAt = DateTimeOffset.UtcNow;
        }

        return views;
    }

    private static AppInstallState ComputeInstallState(ResolvedApp app, DefaultAppView view)
    {
        if (view.Executables.Exists(executable => executable.Exists))
        {
            return AppInstallState.Installed;
        }

        return app.ResolutionError is null ? AppInstallState.NotInstalled : AppInstallState.Unreadable;
    }

    private List<ResolvedApp> Resolve()
    {
        lock (_gate)
        {
            if (_resolved is not null && DateTimeOffset.UtcNow - _resolvedAt < ResolveLifetime)
            {
                return _resolved;
            }
        }

        var resolved = new List<ResolvedApp>
        {
            ResolveNotepad(),
            ResolveVsCode(),
            ResolveWpsOffice(),
        };

        lock (_gate)
        {
            _resolved = resolved;
            _resolvedAt = DateTimeOffset.UtcNow;
            _views = null; // 安装状态可能已变化，下次 GetViews 重新算。
        }

        return resolved;
    }

    private ResolvedApp ResolveNotepad()
    {
        var view = new DefaultAppView
        {
            Id = "windows-notepad",
            DisplayName = "记事本",
            Publisher = "Microsoft Corporation",
            Description = "Windows 11 记事本：WindowsApps 里的实际镜像（主程序）+ System32 启动器（备用）。",
            SignerSubject = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            MinVersion = "11.0",
            PolicyMode = "signer+product+min_version",
            Enabled = true,
        };

        string? resolutionError = null;
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var windowsApps = Path.Combine(programFiles, "WindowsApps");

        try
        {
            if (Directory.Exists(windowsApps))
            {
                var packages = Directory
                    .EnumerateDirectories(windowsApps, "Microsoft.WindowsNotepad_*")
                    .OrderByDescending(path => path, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                foreach (var package in packages)
                {
                    var actual = Path.Combine(package, "Notepad", "Notepad.exe");

                    if (File.Exists(actual))
                    {
                        view.Executables.Add(MakeExecutable(actual, "主程序（WindowsApps 实际镜像）"));
                        break;
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            resolutionError = "无法枚举 WindowsApps（权限不足？）：" + exception.Message;
            _log.Warn("记事本路径解析失败：" + resolutionError);
        }

        var launcher = Path.Combine(Environment.SystemDirectory, "notepad.exe");

        if (File.Exists(launcher))
        {
            view.Executables.Add(MakeExecutable(launcher, "启动器（备用）"));
        }

        return new ResolvedApp(view, resolutionError);
    }

    private ResolvedApp ResolveVsCode()
    {
        var view = new DefaultAppView
        {
            Id = "vscode",
            DisplayName = "Visual Studio Code",
            Publisher = "Microsoft Corporation",
            Description = "VS Code 主程序 Code.exe（用户级或机器级安装）。",
            SignerSubject = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            MinVersion = "1.70",
            PolicyMode = "signer+product+min_version",
            Enabled = true,
        };

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        var candidates = new[]
        {
            (Path.Combine(localAppData, "Programs", "Microsoft VS Code", "Code.exe"), "主程序（用户级安装）"),
            (Path.Combine(programFiles, "Microsoft VS Code", "Code.exe"), "主程序（机器级安装）"),
            (Path.Combine(programFilesX86, "Microsoft VS Code", "Code.exe"), "主程序（32 位安装）"),
        };

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (path, role) in candidates)
        {
            if (string.IsNullOrWhiteSpace(path) || !seen.Add(path))
            {
                continue;
            }

            view.Executables.Add(MakeExecutable(path, role));
        }

        return new ResolvedApp(view, resolutionError: null);
    }

    private ResolvedApp ResolveWpsOffice()
    {
        var view = new DefaultAppView
        {
            Id = "wps-office",
            DisplayName = "WPS Office",
            Publisher = "Kingsoft Office Software",
            Description = "WPS 文字/表格/演示/PDF 主程序，以及会参与打开文件的云服务、控制中心与启动器辅助进程。",
            SignerSubject = "CN=珠海金山办公软件有限公司, O=珠海金山办公软件有限公司, C=CN",
            MinVersion = "11.0",
            PolicyMode = "signer+product+min_version",
            Enabled = true,
        };

        string? resolutionError = null;
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        var roots = new[]
        {
            Path.Combine(programFiles, "WPS Office"),
            Path.Combine(programFilesX86, "WPS Office"),
            Path.Combine(localAppData, "Kingsoft", "WPS Office"),
            Path.Combine(localAppData, "Programs", "WPS Office"),
        };

        var officeDirectories = new List<string>();

        foreach (var root in roots)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            try
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }

                var direct = Path.Combine(root, "office6");

                if (Directory.Exists(direct))
                {
                    officeDirectories.Add(direct);
                }

                // 新版本 WPS 的实际路径是 <安装根>\<版本号>\office6\$...：
                // 只枚举目录名，不递归找文件，避免扫描整个安装目录。
                foreach (var nested in Directory.EnumerateDirectories(root, "office6", SearchOption.AllDirectories))
                {
                    if (!officeDirectories.Contains(nested, StringComparer.OrdinalIgnoreCase))
                    {
                        officeDirectories.Add(nested);
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                resolutionError = $"无法枚举 WPS 安装目录 {root}：{exception.Message}";
                _log.Warn(resolutionError);
            }
        }

        if (officeDirectories.Count == 0)
        {
            // 没安装也给出“预期位置”，让 UI 能显示 NotInstalled 与期望路径。
            var expected = Path.Combine(programFiles, "WPS Office", "office6");

            foreach (var (name, role) in WpsExecutables)
            {
                view.Executables.Add(MakeExecutable(Path.Combine(expected, name), role));
            }

            return new ResolvedApp(view, resolutionError);
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var directory in officeDirectories)
        {
            foreach (var (name, role) in WpsExecutables)
            {
                var path = Path.Combine(directory, name);

                if (!seen.Add(path))
                {
                    continue;
                }

                view.Executables.Add(MakeExecutable(path, role));
            }
        }

        return new ResolvedApp(view, resolutionError);
    }

    private static readonly (string Name, string Role)[] WpsExecutables =
    {
        ("wps.exe", "主程序（WPS 文字）"),
        ("et.exe", "主程序（WPS 表格）"),
        ("wpp.exe", "主程序（WPS 演示）"),
        ("wpspdf.exe", "主程序（WPS PDF）"),
        ("wpscloudsvr.exe", "辅助进程（云服务）"),
        ("wpscenter.exe", "辅助进程（控制中心）"),
        ("ksolaunch.exe", "辅助进程（启动器）"),
    };

    private static DefaultAppExecutable MakeExecutable(string path, string role)
    {
        var executable = new DefaultAppExecutable
        {
            Path = path,
            Role = role,
        };

        try
        {
            executable.Exists = File.Exists(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            executable.Exists = false;
            executable.Error = $"检查文件是否存在失败：{exception.Message}";
        }

        return executable;
    }

    private static DefaultAppView CloneView(DefaultAppView source)
    {
        return new DefaultAppView
        {
            Id = source.Id,
            DisplayName = source.DisplayName,
            Publisher = source.Publisher,
            Description = source.Description,
            SignerSubject = source.SignerSubject,
            MinVersion = source.MinVersion,
            PolicyMode = source.PolicyMode,
            Enabled = source.Enabled,
            InstallState = source.InstallState,
            Executables = source.Executables
                .Select(executable => new DefaultAppExecutable
                {
                    Path = executable.Path,
                    Exists = executable.Exists,
                    Role = executable.Role,
                    Sha256 = executable.Sha256,
                    SignerSubject = executable.SignerSubject,
                    Version = executable.Version,
                    Error = executable.Error,
                })
                .ToList(),
        };
    }

    /// <summary>解析结果：模板视图 + 解析错误（用于区分“没安装”和“读不到”）。</summary>
    private sealed class ResolvedApp
    {
        public ResolvedApp(DefaultAppView template, string? resolutionError)
        {
            Template = template;
            ResolutionError = resolutionError;
        }

        public DefaultAppView Template { get; }

        public string? ResolutionError { get; }
    }
}
