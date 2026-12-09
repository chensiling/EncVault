using System.Diagnostics;
using System.Security.Principal;
using EncClicent.Agent.Native;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>
/// <c>--exec</c>：一次性执行一个管理动作后退出。存在目的只有一个——让 VM 里的
/// 验收脚本在不弹 UI 的情况下，把"设置盒子根目录 / 添加可信应用 / 查看策略"
/// 这几步跑成可断言的命令行调用；它复用 <see cref="AgentRuntime"/> 的全部业务
/// 代码（同样的配置/状态文件、同样的 policy.txt 渲染、同样的审计），不是另一条
/// 绕过校验的捷径。
///
/// 输出约定：每行 <c>KEY: VALUE</c>，动作成功时必有 <c>RESULT: OK</c>；失败时
/// 写 stderr 的 <c>ERROR: ...</c> 并返回 1。脚本据此断言，不用解析中文句子。
/// </summary>
internal static class ExecRunner
{
    /// <summary>执行选项里的动作；返回进程退出码。</summary>
    public static async Task<int> RunAsync(AgentOptions options)
    {
        var action = options.ExecAction!.Trim().ToLowerInvariant();
        var paths = AgentPaths.Resolve(options);
        options.AgentMode = "cli";

        using var log = new AgentLog(paths.LogPath, echoToConsole: false);
        AgentRuntime? runtime = null;

        try
        {
            runtime = AgentRuntime.Create(paths, options, log);

            var identity = BuildIdentity();
            var loggedIn = false;

            try
            {
                // 非开发模式时命令要求"管理员令牌 + 管理员会话角色"；CLI 不弹 UI，
                // 所以按其真实令牌先建立一次管理员会话，动作结束后再注销，避免把
                // 一个假的会话留在 state 里给 UI 看到。
                if (!runtime.Config.DevMode)
                {
                    runtime.Login(identity, new LoginRequest
                    {
                        UserName = Environment.UserName,
                        TenantId = runtime.Config.TenantId,
                        Role = UserRole.Administrator,
                    });
                    loggedIn = true;
                }

                var exitCode = action switch
                {
                    "set-roots" => SetRoots(runtime, identity, options),
                    "clear-roots" => ClearRoots(runtime, identity, options),
                    "trust-app" => TrustApp(runtime, identity, options),
                    "untrust-app" => UntrustApp(runtime, identity, options),
                    "show-policy" => ShowPolicy(runtime),
                    "status" => Status(runtime, identity),
                    "events" => Events(runtime, identity),
                    "server-summary" => ServerSummary(runtime, identity),
                    "server-key" => ServerKeyDownload(runtime),
                    "set-server" => SetServer(runtime, identity, options),
                            "activate-protection" => ActivateProtection(runtime, identity),
                    "deactivate-protection" => DeactivateProtection(runtime, identity),
                    _ => Unknown(action),
                };

                return exitCode;
            }
            finally
            {
                if (loggedIn)
                {
                    runtime.Logout(new LogoutRequest { UserName = Environment.UserName }, identity);
                }
            }
        }
        catch (AgentException exception)
        {
            Console.Error.WriteLine("ERROR: " + exception.Message);
            return 1;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("ERROR: 未处理的异常：" + exception.Message);
            Console.Error.WriteLine(exception);
            return 1;
        }
        finally
        {
            if (runtime is not null)
            {
                await runtime.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private static int SetRoots(AgentRuntime runtime, PipeClientIdentity identity, AgentOptions options)
    {
        var reply = runtime.SetBoxRoots(identity, new SetBoxRootsPayload
        {
            DosPaths = options.ExecArguments.ToList(),
            OperatorName = "cli",
        });

        Print("RESULT", "OK");
        Print("ACTION", "set-roots");
        Print("AGENT_LOG", runtime.Paths.LogPath);
        Print("MESSAGE", reply.Message);
        PrintPolicy(runtime);
        PrintPolicyFileLines(runtime.PolicyFilePath);
        return 0;
    }

    private static int ClearRoots(AgentRuntime runtime, PipeClientIdentity identity, AgentOptions options)
    {
        var reply = runtime.SetBoxRoots(identity, new SetBoxRootsPayload
        {
            DosPaths = new List<string>(),
            OperatorName = "cli",
        });

        Print("RESULT", "OK");
        Print("ACTION", "clear-roots");
        Print("AGENT_LOG", runtime.Paths.LogPath);
        Print("MESSAGE", reply.Message);
        PrintPolicy(runtime);
        PrintPolicyFileLines(runtime.PolicyFilePath);
        return 0;
    }

    private static int TrustApp(AgentRuntime runtime, PipeClientIdentity identity, AgentOptions options)
    {
        var scope = string.Equals(options.ExecScope, "read", StringComparison.OrdinalIgnoreCase)
            ? AccessScope.ReadOnly
            : AccessScope.ReadWrite;

        var reply = runtime.AddManagedApp(identity, new AddManagedAppPayload
        {
            ImagePath = options.ExecArguments[0],
            Scope = scope,
            Reason = "CLI 自动化验收",
            OperatorName = "cli",
        });

        Print("RESULT", "OK");
        Print("ACTION", "trust-app");
        Print("VERDICT", reply.Verdict);
        Print("SCOPE", scope);
        Print("MESSAGE", reply.Message);

        if (reply.App is not null)
        {
            Print("DECISION_ID", reply.App.DecisionId);
            Print("APP_PATH", reply.App.Identity.ImagePath);
            Print("APP_SHA256", reply.App.Identity.Sha256);
            Print("APP_SIGNER", reply.App.Identity.SignerShort);
        }

        if (reply.Request is not null)
        {
            Print("REQUEST_ID", reply.Request.RequestId);
            Print("REQUEST_STATE", reply.Request.State);
        }

        PrintPolicy(runtime);
        PrintPolicyFileLines(runtime.PolicyFilePath);
        return 0;
    }

    private static int UntrustApp(AgentRuntime runtime, PipeClientIdentity identity, AgentOptions options)
    {
        var requested = options.ExecArguments[0];
        var fullPath = TryGetFullPath(requested);

        ManagedApp? app = null;

        foreach (var candidate in runtime.State.ManagedApps)
        {
            var candidatePath = TryGetFullPath(candidate.Identity.ImagePath);

            if (string.Equals(candidatePath, fullPath, StringComparison.OrdinalIgnoreCase))
            {
                app = candidate;
                break;
            }
        }

        Print("RESULT", "OK");
        Print("ACTION", "untrust-app");

        if (app is null)
        {
            Print("REMOVED", "false");
            Print("MESSAGE", "没有找到与该路径匹配的已授权应用（可能已被移除）。");
            PrintPolicy(runtime);
            PrintPolicyFileLines(runtime.PolicyFilePath);
            return 0;
        }

        var reply = runtime.RemoveManagedApp(identity, new RemoveManagedAppPayload
        {
            DecisionId = app.DecisionId,
            OperatorName = "cli",
        });

        Print("REMOVED", "true");
        Print("DECISION_ID", app.DecisionId);
        Print("APP_PATH", app.Identity.ImagePath);
        Print("MESSAGE", reply.Message);
        PrintPolicy(runtime);
        PrintPolicyFileLines(runtime.PolicyFilePath);
        return 0;
    }

    private static int ShowPolicy(AgentRuntime runtime)
    {
        Print("RESULT", "OK");
        Print("ACTION", "show-policy");
        Print("AGENT_LOG", runtime.Paths.LogPath);
        PrintPolicy(runtime);
        PrintPolicyFileLines(runtime.PolicyFilePath);
        return 0;
    }

    private static int Status(AgentRuntime runtime, PipeClientIdentity identity)
    {
        var snapshot = runtime.BuildSnapshot(identity);
        var status = snapshot.Status;

        Print("RESULT", "OK");
        Print("ACTION", "status");
        Print("AGENT_VERSION", snapshot.AgentVersion);
        Print("DEVICE_NAME", status.DeviceName);
        Print("DATA_DIR", status.DataDirectory);
        Print("POLICY_FILE", runtime.PolicyFilePath);
        Print("POLICY_STATE", snapshot.Policy.State);
        Print("POLICY_ACTIVE", snapshot.Policy.PolicyActive);
        Print("POLICY_ROOT_COUNT", snapshot.Policy.Roots.Count);
        Print("POLICY_TRUSTED_COUNT", snapshot.Policy.TrustedImages.Count);
        PrintProtectionStatus(status);
        Print("SERVER_MODE", status.ServerMode);
        Print("DEV_MODE", snapshot.Config.DevMode);
        Print("ALLOWED_APPS", snapshot.AllowedAppCount);
        Print("DEFAULT_APPS_INSTALLED", snapshot.InstalledDefaultAppCount);
        return 0;
    }


    private static int SetServer(AgentRuntime runtime, PipeClientIdentity identity, AgentOptions options)
    {
        if (options.ExecArguments.Count < 1)
        {
            Console.Error.WriteLine("ERROR: set-server 需要 <url> [cert-pin]");
            return 1;
        }

        var reply = runtime.SetPreferences(identity, new SetPreferencesPayload
        {
            ServerUrl = options.ExecArguments[0],
            ServerCertPin = options.ExecArguments.Count > 1 ? options.ExecArguments[1] : "",
            OfflineTtlHours = runtime.Config.OfflineTtlHours,
            OperatorName = "cli",
        });

        Print("RESULT", "OK");
        Print("ACTION", "set-server");
        Print("SERVER_URL", reply.Config.ServerUrl);
        Print("SERVER_CERT_PIN", reply.Config.ServerCertPin);
        Print("SERVER_MODE", reply.Config.ServerMode);
        Print("MESSAGE", reply.Message);
        return 0;
    }

    private static int ServerKeyDownload(AgentRuntime runtime)
    {
        var destination = Path.Combine(runtime.Paths.DataDirectory, "server-signing.pub.xml");
        var result = new ServerClient().DownloadSigningKey(runtime.Config, destination);

        Print("RESULT", result.Success ? "OK" : "FAILED");
        Print("ACTION", "server-key");
        Print("KEY_PATH", result.Path);
        Print("MESSAGE", result.Message);
        return result.Success ? 0 : 1;
    }

    private static int ServerSummary(AgentRuntime runtime, PipeClientIdentity identity)
    {
        var reply = runtime.GetServerSummary(identity);
        var server = reply.Server;

        Print("RESULT", "OK");
        Print("ACTION", "server-summary");
        Print("SERVER_URL", server.Url);
        Print("SERVER_STATE", server.State);
        Print("SERVER_MESSAGE", server.Message);
        Print("DEVICE_COUNT", server.DeviceCount);
        Print("POLICY_VERSION", server.PolicyVersion);
        Print("POLICY_ROOTS", server.RootCount);
        Print("POLICY_TRUSTED", server.TrustedCount);

        for (var i = 0; i < server.TrustedPaths.Count && i < 20; i++)
        {
            Print($"TRUSTED_{i}_PATH", server.TrustedPaths[i]);
        }
        Print("FILE_COUNT", server.FileCount);
        Print("DELIVERED_COUNT", server.DeliveredCount);
        Print("PENDING_DELETIONS", server.PendingDeletions);

        Print("AUDIT_COUNT", server.RecentAudit.Count);

        for (var i = 0; i < server.RecentAudit.Count && i < 5; i++)
        {
            Print($"AUDIT_{i}_TYPE", server.RecentAudit[i].Type);
            Print($"AUDIT_{i}_TIME", server.RecentAudit[i].Time);
        }

        for (var i = 0; i < server.Files.Count; i++)
        {
            Print($"FILE_{i}_ID", server.Files[i].ServerFileId);
            Print($"FILE_{i}_PATH", server.Files[i].TargetPath);
            Print($"FILE_{i}_MASK", server.Files[i].Mask);
            Print($"FILE_{i}_STATE", server.Files[i].State);
        }

        return 0;
    }

    private static int Events(AgentRuntime runtime, PipeClientIdentity identity)
    {
        var snapshot = runtime.BuildSnapshot(identity);
        var denials = snapshot.RecentDenials;
        var eventDirectory = Path.GetDirectoryName(runtime.PolicyFilePath) ?? "";
        var eventFiles = string.IsNullOrWhiteSpace(eventDirectory)
            ? Array.Empty<string>()
            : Directory.EnumerateFiles(eventDirectory, "events*.jsonl").OrderBy(path => path).ToArray();

        Print("RESULT", "OK");
        Print("ACTION", "events");
        Print("EVENT_DIR", eventDirectory);
        Print("EVENT_FILE_COUNT", eventFiles.Length);

        for (var i = 0; i < eventFiles.Length; i++)
        {
            Print($"EVENT_FILE_{i}", Path.GetFileName(eventFiles[i]));
        }

        Print("DENIAL_COUNT", denials.Count);

        for (var i = 0; i < denials.Count; i++)
        {
            var denial = denials[i];
            Print($"DENIAL_{i}_SEQ", denial.Sequence);
            Print($"DENIAL_{i}_TYPE", denial.Type);
            Print($"DENIAL_{i}_STATUS", denial.Status);
            Print($"DENIAL_{i}_PATH", denial.Path);
            Print($"DENIAL_{i}_SUMMARY", denial.Summary);
        }

        return 0;
    }

    /// <summary>
    /// --exec activate-protection：与 UI 的 ActivateProtection 走同一份业务代码
    /// （同配置、同 policy.txt、同审计）。失败时打印 RESULT: FAILED + MESSAGE 并
    /// 以退出码 1 结束，脚本可以直接断言"主机上必须失败"。
    /// </summary>
    private static int ActivateProtection(AgentRuntime runtime, PipeClientIdentity identity)
    {
        var reply = runtime.ActivateProtection(identity, new ProtectionActionRequest { OperatorName = "cli" });
        return PrintProtectionResult(runtime, "activate-protection", reply);
    }

    /// <summary>--exec deactivate-protection：停止 EncService 锁盒（驱动保持加载）。</summary>
    private static int DeactivateProtection(AgentRuntime runtime, PipeClientIdentity identity)
    {
        var reply = runtime.DeactivateProtection(identity, new ProtectionActionRequest { OperatorName = "cli" });
        return PrintProtectionResult(runtime, "deactivate-protection", reply);
    }

    private static int PrintProtectionResult(AgentRuntime runtime, string action, ProtectionActionReply reply)
    {
        Print("RESULT", reply.Success ? "OK" : "FAILED");
        Print("ACTION", action);
        Print("ARMED", reply.Armed);
        Print("MESSAGE", reply.Message);
        Print("AGENT_LOG", runtime.Paths.LogPath);

        if (runtime.Protection.LastDriverSysPath.Length > 0)
        {
            Print("DRIVER_PATH", runtime.Protection.LastDriverSysPath);
        }

        if (runtime.Protection.LastKeyServiceExePath.Length > 0)
        {
            Print("KEY_SERVICE_PATH", runtime.Protection.LastKeyServiceExePath);
        }

        PrintProtectionStatus(reply.Status);
        PrintPolicy(runtime);
        PrintPolicyFileLines(runtime.PolicyFilePath);

        if (reply.Success)
        {
            return 0;
        }

        Console.Error.WriteLine("ERROR: " + reply.Message);
        return 1;
    }

    /// <summary>
    /// 保护生命周期的机器可读输出。UI 读取的是同一组 Contract 字段
    /// （DeviceStatus.ProtectionArmed / ProtectionManaged / ProtectionMessage）。
    /// </summary>
    private static void PrintProtectionStatus(DeviceStatus status)
    {
        Print("PROTECTION_MANAGED", status.ProtectionManaged);
        Print("PROTECTION_ARMED", status.ProtectionArmed);
        Print("PROTECTION_MESSAGE", status.ProtectionMessage);
        Print("DRIVER_INSTALLED", status.DriverInstalled);
        Print("DRIVER_RUNNING", status.DriverRunning);
        Print("DRIVER_STATE", status.DriverStateText);
        Print("KEY_SERVICE_RUNNING", status.KeyServiceRunning);
        Print("KEY_SERVICE_PID", status.KeyServiceProcessId);
    }

    private static int Unknown(string action)
    {
        Console.Error.WriteLine($"ERROR: 未知的 --exec 动作：{action}");
        return 2;
    }

    /// <summary>打印当前策略视图的机器可读字段。</summary>
    private static void PrintPolicy(AgentRuntime runtime)
    {
        var policy = runtime.CurrentPolicy;

        Print("POLICY_FILE", runtime.PolicyFilePath);
        Print("POLICY_STATE", policy.State);
        Print("POLICY_VERSION", policy.LocalVersion);
        Print("POLICY_MESSAGE", policy.Message);
        Print("POLICY_ACTIVE", policy.PolicyActive);
        Print("POLICY_WRITTEN_UTC", policy.WrittenUtc?.ToString("O") ?? "");

        foreach (var root in policy.Roots)
        {
            Print("ROOT", $"{root.DosPath} -> {root.DevicePath} | enabled={root.Enabled} | exists={root.Exists}");
        }

        foreach (var trusted in policy.TrustedImages)
        {
            Print("TRUSTED", $"{trusted.DosPath} -> {trusted.DevicePath} | {trusted.AppName} | {trusted.Source}");
        }
    }

    /// <summary>把 policy.txt 的非注释行原样打印成 POLICY_LINE，验收脚本直接断言内容。</summary>
    private static void PrintPolicyFileLines(string policyFilePath)
    {
        if (!File.Exists(policyFilePath))
        {
            Print("POLICY_FILE_EXISTS", "false");
            return;
        }

        Print("POLICY_FILE_EXISTS", "true");

        foreach (var line in File.ReadAllLines(policyFilePath))
        {
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            Console.WriteLine("POLICY_LINE: " + line);
        }
    }

    private static void Print(string key, object? value)
    {
        Console.WriteLine($"{key}: {value}");
    }

    private static string TryGetFullPath(string path)
    {
        try
        {
            return Path.GetFullPath(path);
        }
        catch
        {
            return path;
        }
    }

    private static PipeClientIdentity BuildIdentity()
    {
        var isAdministrator = false;

        try
        {
            using var current = WindowsIdentity.GetCurrent();
            isAdministrator = new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or System.Security.SecurityException)
        {
            isAdministrator = false;
        }

        using var process = Process.GetCurrentProcess();

        return new PipeClientIdentity
        {
            ProcessId = process.Id,
            ProcessName = process.ProcessName,
            IsAdministrator = isAdministrator,
        };
    }
}
