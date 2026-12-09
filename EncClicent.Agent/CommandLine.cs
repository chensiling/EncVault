namespace EncClicent.Agent;

/// <summary>
/// Agent 的启动选项。命令行是唯一入口：服务形态由 SCM 用 <c>--service</c> 拉起，
/// 开发联调用 <c>--console</c>，验收用 <c>--selftest</c>。把解析结果收进一个
/// 对象，而不是让 Program 里到处读 args，是为了后续加参数（例如 --server-url）
/// 时不用改运行逻辑。
/// </summary>
internal sealed class AgentOptions
{
    /// <summary>强制控制台模式。</summary>
    public bool ConsoleMode { get; set; }

    /// <summary>强制 Windows 服务模式（未由 SCM 启动时直接报错，不回落）。</summary>
    public bool ServiceMode { get; set; }

    /// <summary>运行进程内自测。</summary>
    public bool SelfTest { get; set; }

    /// <summary>强制开发模式（覆盖配置文件里的 DevMode=false）。</summary>
    public bool DevMode { get; set; }

    /// <summary>
    /// 一次性自动化动作（--exec）。非空时进程执行完该动作立即退出，不开控制台、
    /// 不装服务、不监听管道；供 VM 验收脚本在真实数据目录上配置策略。
    /// </summary>
    public string? ExecAction { get; set; }

    /// <summary>--exec 的路径/文本参数（可重复，顺序保留）。</summary>
    public List<string> ExecArguments { get; } = new();

    /// <summary>--exec trust-app 的授权范围：read | rw（默认 rw）。</summary>
    public string ExecScope { get; set; } = "rw";

    /// <summary>安装 Windows 服务。</summary>
    public bool Install { get; set; }

    /// <summary>卸载 Windows 服务。</summary>
    public bool Uninstall { get; set; }

    /// <summary>打印帮助。</summary>
    public bool ShowHelp { get; set; }

    /// <summary>打印版本。</summary>
    public bool ShowVersion { get; set; }

    /// <summary>命令行指定的数据目录（覆盖默认位置）。</summary>
    public string? DataDirectory { get; set; }

    /// <summary>命令行指定的管道名（覆盖配置文件）。</summary>
    public string? PipeName { get; set; }

    /// <summary>命令行指定的 policy.txt 路径（覆盖配置文件与默认位置）。</summary>
    public string? PolicyFile { get; set; }

    /// <summary>
    /// 父进程 PID（可选）。UI 以 <c>--console --parent-pid &lt;ui-pid&gt;</c> 拉起临时
    /// Agent 时必须设置：父进程一退出（包括崩溃），Agent 立即停密钥服务锁盒并退出，
    /// 避免留下"UI 已关闭但盒子仍解锁"的后台进程。
    /// </summary>
    public int ParentProcessId { get; set; }

    /// <summary>实际运行形态：console / service / selftest。</summary>
    public string AgentMode { get; set; } = "console";

    /// <summary>参数解析错误；非空时 Program 打印用法并以退出码 2 结束。</summary>
    public string? ParseError { get; set; }
}

/// <summary>命令行解析与帮助文本。刻意不引 System.CommandLine：零依赖是硬约束。</summary>
internal static class CommandLine
{
    /// <summary>帮助文本。验收脚本会用 --help 检查 --selftest / --console 是否被提到。</summary>
    public const string HelpText = """
        EncVault Agent 0.1.0 —— 客户端策略、应用准入、审计与命名管道服务

        用法：
          EncClicent.Agent.exe [选项]

        运行模式（不指定时先尝试由 SCM 启动，非服务启动自动回落控制台）：
          --console              以控制台前台方式运行（开发/联调用；Ctrl+C 优雅退出）
          --parent-pid <pid>     父进程退出时自动停密钥服务锁盒并退出（UI 启动的临时 Agent 用）
          --service              以 Windows 服务方式运行，必须由 SCM 启动
          --install              把本程序注册为 Windows 服务 EncVaultAgent（需管理员）
          --uninstall            从 SCM 删除 EncVaultAgent 服务（需管理员）

        数据与管道：
          --data-dir <路径>      Agent 数据目录（默认 %ProgramData%\EncVault\client；
                                 不可写时回落 %LOCALAPPDATA%\EncVault\client）
          --pipe-name <名称>     UI 连接用的命名管道名（默认 EncVaultAgent-v1）
          --policy-file <路径>   写入 EncService 读取的 policy.txt
                                 （默认 %ProgramData%\EncVault\policy.txt；
                                 指定 --data-dir 时默认 <数据目录>\policy.txt）

        开发与自检：
          --dev                  强制开发模式（本地模拟决策、非管理员令牌可审批、不做验签）
          --selftest             进程内启动 Agent 并跑完整自检；成功输出 "SELFTEST PASS n/n"，
                                 退出码 0。不依赖驱动 / EncService / 管理员权限。
          --version              打印版本号
          --help                 打印本帮助

        自动化（VM 验收/脚本用；动作执行完即退出；装/加载驱动需管理员）：
          --exec <动作>          set-roots | clear-roots | trust-app | untrust-app |
                                 show-policy | status | events |
                                 activate-protection | deactivate-protection |
                                 server-summary | set-server | server-key
          --arg <值>             --exec 的路径/文本参数（可重复）：set-roots 可给多个根目录；
                                 trust-app / untrust-app 给一个镜像路径；
                                 set-server 给 <url> [cert-pin]；server-key 无参数
          --scope read|rw        trust-app 的授权范围（默认 rw）

          动作说明：
            activate-protection    保护激活：渲染 policy.txt → 确保 DrvEncVault 已安装
                                   （缺则安装）并加载 → 启动 EncService（盒子解锁）。
                                   需要管理员/SYSTEM 才能装/加载驱动；没有驱动文件或
                                   权限不足时返回明确中文错误，绝不假装成功。
            deactivate-protection  保护停用：停止 EncService（盒子 fail closed 锁定；
                                   加密文件全部拒绝访问）。驱动保持加载——锁盒期间
                                   仍会拦截并拒绝盒内明文写入。

          --exec 直接读写 %ProgramData%\EncVault\client 的配置并渲染
          %ProgramData%\EncVault\policy.txt（EncService 读的那个文件），所以默认
          路径就是真实部署路径；配 --data-dir 时退回隔离目录。每一行结果同时以
          "KEY: VALUE" 打印，供验收脚本断言（status 会输出 PROTECTION_ARMED /
          PROTECTION_MESSAGE）。

        说明：
          * 远程服务端（Doc 12.2 的 gRPC/HTTPS 形态）尚未接入：配置服务端地址后，
            应用上传/验证会返回明确的“尚未接入”错误，绝不假装成功。
          * 脱密（Doc 12.8）尚未接入：当前 IPC 协议里没有脱密命令，Agent 不会伪造成功。
          * 驱动 / EncService 不存在时 Agent 仍可运行：设备状态显示未安装/未运行，
            策略文件照常渲染，供密钥服务下次启动时读取。驱动只在验收 VM 内
            安装/加载（开发主机只构建），主机上 activate-protection 会给出明确失败。
          * 保护生命周期：客户端启动/登录后由 UI 调用 ActivateProtection（或这里
            的 activate-protection）；最后一个 UI 连接断开 5 秒后 Agent 自动停止
            EncService 锁盒（LockBoxOnClientExit=true 时），Agent 停止时若已激活
            也会先锁盒。驱动始终不卸载。

        退出码：0 成功；1 运行失败或自测失败；2 参数错误。
        """;

    /// <summary>解析 argv；不认识或缺少取值的参数记为 <see cref="AgentOptions.ParseError"/>。</summary>
    public static AgentOptions Parse(string[] args)
    {
        var options = new AgentOptions();

        for (var index = 0; index < args.Length; index++)
        {
            var raw = args[index];
            var (key, inlineValue) = SplitOption(raw);

            switch (key.ToLowerInvariant())
            {
                case "--help":
                case "-h":
                case "/?":
                case "/help":
                    options.ShowHelp = true;
                    break;

                case "--version":
                case "-v":
                    options.ShowVersion = true;
                    break;

                case "--console":
                    options.ConsoleMode = true;
                    break;

                case "--service":
                    options.ServiceMode = true;
                    break;

                case "--selftest":
                    options.SelfTest = true;
                    break;

                case "--dev":
                    options.DevMode = true;
                    break;

                case "--exec":
                    options.ExecAction = TakeValue(args, ref index, inlineValue, key, options);
                    break;

                case "--arg":
                    {
                        var value = TakeValue(args, ref index, inlineValue, key, options);
                        if (value is not null)
                        {
                            options.ExecArguments.Add(value);
                        }
                    }
                    break;

                case "--scope":
                    options.ExecScope = TakeValue(args, ref index, inlineValue, key, options) ?? options.ExecScope;
                    break;

                case "--install":
                    options.Install = true;
                    break;

                case "--uninstall":
                    options.Uninstall = true;
                    break;

                case "--data-dir":
                    options.DataDirectory = TakeValue(args, ref index, inlineValue, key, options);
                    break;

                case "--pipe-name":
                    options.PipeName = TakeValue(args, ref index, inlineValue, key, options);
                    break;

                case "--policy-file":
                    options.PolicyFile = TakeValue(args, ref index, inlineValue, key, options);
                    break;

                case "--parent-pid":
                    {
                        var value = TakeValue(args, ref index, inlineValue, key, options);
                        if (value is not null)
                        {
                            if (!int.TryParse(value, out var parentPid) || parentPid <= 0)
                            {
                                options.ParseError ??= $"--parent-pid 需要正整数，实际为：{value}";
                            }
                            else
                            {
                                options.ParentProcessId = parentPid;
                            }
                        }
                    }
                    break;

                default:
                    options.ParseError ??= $"未知参数：{raw}";
                    break;
            }
        }

        if (options.ParseError is null)
        {
            if (options.ConsoleMode && options.ServiceMode)
            {
                options.ParseError = "--console 与 --service 不能同时指定";
            }
            else if ((options.Install || options.Uninstall || options.SelfTest) && (options.ConsoleMode || options.ServiceMode))
            {
                options.ParseError = "--install / --uninstall / --selftest 不能与 --console / --service 同时指定";
            }
            else if (options.Install && options.Uninstall)
            {
                options.ParseError = "--install 与 --uninstall 不能同时指定";
            }
            else if (options.ExecAction is not null &&
                     (options.ConsoleMode || options.ServiceMode || options.Install || options.Uninstall || options.SelfTest))
            {
                options.ParseError = "--exec 不能与 --console/--service/--install/--uninstall/--selftest 同时指定";
            }
            else if (options.ExecAction is not null)
            {
                options.ParseError = ValidateExec(options);
            }
        }

        return options;
    }

    /// <summary>校验 --exec 的动作、参数个数与 --scope；返回错误文本，合法时返回 null。</summary>
    private static string? ValidateExec(AgentOptions options)
    {
        var action = (options.ExecAction ?? "").Trim().ToLowerInvariant();
        options.ExecAction = action;

        if (action is not ("set-roots" or "clear-roots" or "trust-app" or "untrust-app" or "show-policy" or "status"
            or "events" or "activate-protection" or "deactivate-protection" or "server-summary" or "set-server" or "server-key"))
        {
            return $"未知的 --exec 动作：{options.ExecAction}（可用：set-roots / clear-roots / trust-app / untrust-app / " +
                   "show-policy / status / events / activate-protection / deactivate-protection / server-summary / set-server / server-key）";
        }

        var scope = (options.ExecScope ?? "").Trim().ToLowerInvariant();

        options.ExecScope = scope switch
        {
            "read" or "readonly" or "read-only" or "ro" => "read",
            "rw" or "readwrite" or "read-write" => "rw",
            _ => "",
        };

        if (options.ExecScope.Length == 0)
        {
            return "--scope 只能是 read 或 rw";
        }

        return action switch
        {
            "set-roots" when options.ExecArguments.Count == 0 =>
                "set-roots 至少需要一个根目录：--arg C:\\testbox（可重复）",
            "set-server" when options.ExecArguments.Count == 0 =>
                "set-server 需要 --arg <url>，可选第二个 --arg <cert-pin>",
            "clear-roots" or "show-policy" or "status" or "events" or "activate-protection" or "deactivate-protection"
                when options.ExecArguments.Count > 0 =>
                $"{action} 不接受 --arg 参数",
            "trust-app" or "untrust-app" when options.ExecArguments.Count != 1 =>
                $"{action} 需要一个镜像路径：--arg C:\\...\\app.exe",
            _ => null,
        };
    }

    /// <summary>把 "--name=value" 拆成 (--name, value)；否则 value 为 null。</summary>
    private static (string Key, string? Value) SplitOption(string raw)
    {
        if (raw.StartsWith("--", StringComparison.Ordinal))
        {
            var equals = raw.IndexOf('=');

            if (equals > 2)
            {
                return (raw[..equals], raw[(equals + 1)..]);
            }
        }

        return (raw, null);
    }

    private static string? TakeValue(string[] args, ref int index, string? inlineValue, string key, AgentOptions options)
    {
        if (inlineValue is not null)
        {
            if (string.IsNullOrWhiteSpace(inlineValue))
            {
                options.ParseError ??= $"{key} 需要一个非空取值";
                return null;
            }

            return inlineValue;
        }

        if (index + 1 >= args.Length || args[index + 1].StartsWith('-'))
        {
            options.ParseError ??= $"{key} 需要一个取值（例如 {key} C:\\path）";
            return null;
        }

        index++;
        return args[index];
    }
}
