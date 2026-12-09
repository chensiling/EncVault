using System.Globalization;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using EncClicent.Contracts;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Json;
using EncClicent.Contracts.Models;
using EncClicent.Contracts.Util;

namespace EncClicent.Agent;

/// <summary>
/// <c>--selftest</c>：在进程内启动一个真正的 Agent（真数据目录、真命名管道），
/// 再用 Contracts 的 <see cref="AgentPipeClient"/> 走完整条业务链路。这比“直接调
/// 方法”更能证明 UI 会看到的行为：参数解析、协议版本、权限、策略文件内容、
/// 审计哈希链都被验证了一遍。
///
/// 不依赖驱动 / EncService / 管理员：设备状态断言只接受“未安装/未运行”的降级
/// 结果；审批权限在 DevMode 下走开发模式旁路。临时数据目录默认保留并打印，
/// 方便验收脚本进去检查 agent.log / 配置 / 审计 / policy.txt。
/// </summary>
internal static class SelfTestRunner
{
    public static async Task<int> RunAsync(AgentOptions options)
    {
        Console.WriteLine(new string('=', 72));
        Console.WriteLine($"  {ProductInfo.AgentDisplayName} 自测（进程内 Agent + 真实命名管道 + 真实文件）");
        Console.WriteLine(new string('=', 72));

        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        var tempRoot = !string.IsNullOrWhiteSpace(options.DataDirectory)
            ? Path.GetFullPath(options.DataDirectory)
            : Path.Combine(Path.GetTempPath(), $"EncVaultAgent-selftest-{stamp}-{Guid.NewGuid().ToString("N")[..4]}");

        Directory.CreateDirectory(tempRoot);

        var pipeName = string.IsNullOrWhiteSpace(options.PipeName)
            ? "EncVaultAgent-selftest-" + Guid.NewGuid().ToString("N")[..8]
            : options.PipeName;

        var policyFile = string.IsNullOrWhiteSpace(options.PolicyFile)
            ? Path.Combine(tempRoot, ProductInfo.PolicyFileName)
            : Path.GetFullPath(options.PolicyFile);

        // 自测固定开发模式：验收机可能不是管理员，而且这里要验证“审批流水线”本身。
        var selftestOptions = new AgentOptions
        {
            ConsoleMode = true,
            DevMode = true,
            SelfTest = true,
            DataDirectory = tempRoot,
            PipeName = pipeName,
            PolicyFile = policyFile,
            AgentMode = "selftest",
        };

        var paths = AgentPaths.Resolve(selftestOptions);
        using var log = new AgentLog(paths.LogPath, echoToConsole: true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(180));
        var cancellationToken = timeout.Token;

        Console.WriteLine($"临时数据目录：{paths.DataDirectory}");
        Console.WriteLine($"策略文件    ：{policyFile}");
        Console.WriteLine($"管道名      ：{pipeName}");
        Console.WriteLine($"审计目录    ：{paths.AuditDirectory}");
        Console.WriteLine($"日志        ：{paths.LogPath}");
        Console.WriteLine();

        var results = new AssertionSet();
        AgentRuntime? runtime = null;
        AgentPipeClient? client = null;
        long scannedBeforeRestart = 0;
        long maxSequenceBeforeRestart = 0;
        string deviceIdBeforeRestart = "";
        string firstAcknowledgedDecisionId = "";

        try
        {
            // ---------- 1. 启动进程内 Agent，连接管道 ----------
            runtime = AgentRuntime.Create(paths, selftestOptions, log);
            await runtime.StartAsync(cancellationToken).ConfigureAwait(false);

            client = new AgentPipeClient(pipeName);
            await client.ConnectAsync(TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);

            var ping = await client.PingAsync(cancellationToken).ConfigureAwait(false);
            results.Check("Ping：返回 Agent 版本", ping.AgentVersion == ProductInfo.Version, ping.AgentVersion);
            results.Check("Ping：管道协议版本一致", ping.ProtocolVersion == ProductInfo.PipeProtocolVersion, $"v{ping.ProtocolVersion}");
            results.Check("Ping：管道名一致", ping.PipeName == pipeName, ping.PipeName);
            results.Check("Ping：运行模式=selftest", ping.AgentMode == "selftest", ping.AgentMode);
            results.Check("Ping：开发模式=true", ping.DevMode);

            // ---------- 2. 登录 ----------
            var login = await client
                .SendAsync<LoginReply>(
                    AgentCommand.Login,
                    new LoginRequest { UserName = "selftest", TenantId = "dev-tenant", Role = UserRole.Approver },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("Login：返回会话", login.Session is not null);
            results.Check("Login：用户名正确", login.Session!.UserName == "selftest", login.Session.UserName);
            results.Check("Login：开发模式会话", login.Session.DevMode);
            results.Check("Login：开发模式保留审批角色", login.Session.Role == UserRole.Approver, login.Session.Role.ToString());
            results.Check("Login：附带快照", login.Snapshot is not null);

            // ---------- 2b. 并发连接：两个客户端同时在线 ----------
            await using (var secondClient = new AgentPipeClient(pipeName))
            {
                await secondClient.ConnectAsync(TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
                var concurrentPings = await Task.WhenAll(
                        client.PingAsync(cancellationToken),
                        secondClient.PingAsync(cancellationToken))
                    .ConfigureAwait(false);

                results.Check(
                    "并发连接：两个客户端同时 Ping 成功",
                    concurrentPings.All(item => item.AgentVersion == ProductInfo.Version && item.ProtocolVersion == ProductInfo.PipeProtocolVersion),
                    string.Join(",", concurrentPings.Select(item => item.PipeName)));
            }

            // ---------- 3. 快照 / 设备状态 / 默认应用 / 模拟策略 ----------
            // B14：EncService 的 events.jsonl 与 policy.txt 同目录；这里写两条合成
            // 拒绝事件，验证 Agent 读取/解析后确实把它们放进 UI 快照。
            var eventFile = Path.Combine(Path.GetDirectoryName(policyFile) ?? paths.DataDirectory, "events.jsonl");
            File.WriteAllText(
                eventFile,
                "{\"seq\":41,\"time\":\"2026-10-28T12:00:00.000Z\",\"type\":\"open-denied\",\"status\":3221225524,\"path\":\"C:\\\\testbox\\\\a.enc\"}\r\n" +
                "{\"seq\":42,\"time\":\"2026-10-28T12:00:01.000Z\",\"type\":\"shadow-stale\",\"status\":3221225524,\"path\":\"D:\\\\out\\\\a.txt\"}\r\n",
                new UTF8Encoding(false));

            var snapshot = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            var deviceId = snapshot.Status.DeviceId;
            deviceIdBeforeRestart = deviceId;

            results.Check("Snapshot：B14 驱动拒绝事件已进入快照", snapshot.RecentDenials.Count == 2, snapshot.RecentDenials.Count.ToString());
            results.Check(
                "Snapshot：B14 拒绝事件最新在前且带中文摘要",
                snapshot.RecentDenials.Count == 2 &&
                snapshot.RecentDenials[0].Type == "shadow-stale" &&
                snapshot.RecentDenials[0].Summary.Contains("B 镜像", StringComparison.Ordinal) &&
                snapshot.RecentDenials[1].Path.Contains("a.enc", StringComparison.OrdinalIgnoreCase),
                string.Join(" | ", snapshot.RecentDenials.Select(item => item.Summary)));

            results.Check("Snapshot：设备 ID 形如 DEV-+12hex", deviceId.StartsWith("DEV-", StringComparison.Ordinal) && deviceId.Length == 16, deviceId);
            results.Check("Snapshot：运行模式=selftest", snapshot.Status.AgentMode == "selftest", snapshot.Status.AgentMode);
            results.Check("Snapshot：数据目录与启动一致", SamePath(snapshot.Status.DataDirectory, paths.DataDirectory), snapshot.Status.DataDirectory);
            results.Check("Snapshot：管道名一致", snapshot.Status.PipeName == pipeName, snapshot.Status.PipeName);
            results.Check("Snapshot：Agent 版本一致", snapshot.Status.AgentVersion == ProductInfo.Version, snapshot.Status.AgentVersion);
            results.Check("Snapshot：调用者管理员标记与会话一致", snapshot.Status.CallerIsAdmin == login.Session.IsWindowsAdmin);
            results.Check("Snapshot：设备状态含 SCM/密钥服务探测结果", snapshot.Status.DriverStateText.Length > 0, snapshot.Status.DriverStateText);
            results.Check("Snapshot：默认应用 3 个", snapshot.DefaultApps.Count == 3, string.Join(",", snapshot.DefaultApps.Select(app => app.Id)));
            results.Check(
                "Snapshot：默认应用字段完整",
                snapshot.DefaultApps.All(app => app.Id.Length > 0 && app.DisplayName.Length > 0 && app.Executables.Count > 0));
            results.Check("Snapshot：策略文件路径正确", SamePath(snapshot.Policy.PolicyFilePath, policyFile), snapshot.Policy.PolicyFilePath);
            results.Check("Snapshot：初始无已授权应用", snapshot.ManagedApps.Count == 0);
            results.Check("Snapshot：初始无审批记录", snapshot.Approvals.Count == 0);
            results.Check("Snapshot：初始最近审计为空链", snapshot.RecentAudit.ChainState is AuditChainState.Empty or AuditChainState.Valid);
            results.Check(
                "Snapshot：本地模拟策略快照存在",
                snapshot.ServerPolicy is not null && snapshot.ServerPolicy.ServerSignature.StartsWith("dev-mock:", StringComparison.Ordinal),
                snapshot.ServerPolicy?.ServerSignature ?? "(null)");
            results.Check("Snapshot：策略快照版本>=1", snapshot.ServerPolicy?.PolicyVersion >= 1, snapshot.ServerPolicy?.PolicyVersion.ToString() ?? "0");
            results.Check("Snapshot：策略快照含 3 个默认应用 ID", snapshot.ServerPolicy?.DefaultAllowIds.Count == 3);
            results.Check("Snapshot：策略快照在有效期内", snapshot.ServerPolicy?.IsFresh == true);
            results.Check("Snapshot：策略文件启动时已渲染", File.Exists(policyFile), policyFile);

            // ---------- 3b. 保护生命周期：自测绝不碰真实驱动/密钥服务 ----------
            results.Check(
                "Snapshot：自测模式不接管保护生命周期（ManageProtection=false）",
                !snapshot.Status.ProtectionManaged,
                snapshot.Status.ProtectionManaged.ToString());

            results.Check(
                "Snapshot：保护状态说明非空（UI 可直接显示）",
                !string.IsNullOrWhiteSpace(snapshot.Status.ProtectionMessage),
                snapshot.Status.ProtectionMessage);

            results.Check(
                "Snapshot：ProtectionArmed 与驱动/密钥服务实际探测一致",
                snapshot.Status.ProtectionArmed == snapshot.Status.IsProtectionHealthy,
                $"armed={snapshot.Status.ProtectionArmed}；driver={snapshot.Status.DriverRunning}；service={snapshot.Status.KeyServiceRunning}");

            var activationDenied = await CaptureAgentErrorAsync(
                    () => client!.SendAsync<ProtectionActionReply>(
                        AgentCommand.ActivateProtection,
                        new ProtectionActionRequest { OperatorName = "selftest" },
                        cancellationToken))
                .ConfigureAwait(false);

            results.Check(
                "Protection：自测模式下 ActivateProtection 被明确拒绝（不安装/加载驱动、不起服务）",
                activationDenied is not null &&
                activationDenied.Code == "agent_error" &&
                activationDenied.Message.Contains("ManageProtection", StringComparison.Ordinal),
                activationDenied?.Message ?? "(没有拒绝——说明自测可能尝试了真实保护动作)");

            var deactivationDenied = await CaptureAgentErrorAsync(
                    () => client!.SendAsync<ProtectionActionReply>(
                        AgentCommand.DeactivateProtection,
                        new ProtectionActionRequest { OperatorName = "selftest" },
                        cancellationToken))
                .ConfigureAwait(false);

            results.Check(
                "Protection：自测模式下 DeactivateProtection 同样被拒绝",
                deactivationDenied is not null &&
                deactivationDenied.Code == "agent_error" &&
                deactivationDenied.Message.Contains("ManageProtection", StringComparison.Ordinal),
                deactivationDenied?.Message ?? "(没有拒绝)");

            // ---------- 4. 设置保护根目录 ----------
            var boxDirectory = Path.Combine(paths.DataDirectory, "box");
            Directory.CreateDirectory(boxDirectory);
            var expectedRootDevicePath = PolicyPath.ToDevicePath(boxDirectory);

            var rootsReply = await client
                .SendAsync<SetBoxRootsReply>(
                    AgentCommand.SetBoxRoots,
                    new SetBoxRootsPayload { DosPaths = new List<string> { boxDirectory }, OperatorName = "selftest" },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("SetBoxRoots：返回策略视图", rootsReply.Policy is not null);
            results.Check("SetBoxRoots：1 个根目录", rootsReply.Policy!.Roots.Count == 1, rootsReply.Policy.Roots.Count.ToString(CultureInfo.InvariantCulture));
            results.Check(
                "SetBoxRoots：设备路径为 \\Device\\...",
                rootsReply.Policy.Roots.Count == 1 && rootsReply.Policy.Roots[0].DevicePath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase),
                rootsReply.Policy.Roots.FirstOrDefault()?.DevicePath ?? "");
            results.Check(
                "SetBoxRoots：设备路径与 PolicyPath 换算一致",
                rootsReply.Policy.Roots.Count == 1 &&
                string.Equals(rootsReply.Policy.Roots[0].DevicePath, expectedRootDevicePath, StringComparison.OrdinalIgnoreCase));
            results.Check(
                "SetBoxRoots：状态为 Written / WrittenNoKeyService",
                rootsReply.Policy.State is PolicyApplyState.Written or PolicyApplyState.WrittenNoKeyService,
                rootsReply.Policy.State.ToString());
            results.Check("SetBoxRoots：本地策略版本>=1", rootsReply.Policy.LocalVersion >= 1, rootsReply.Policy.LocalVersion.ToString(CultureInfo.InvariantCulture));
            results.Check("SetBoxRoots：策略文件存在", File.Exists(policyFile));

            var policyBytes = File.ReadAllBytes(policyFile);
            var hasBom = policyBytes.Length >= 3 && policyBytes[0] == 0xEF && policyBytes[1] == 0xBB && policyBytes[2] == 0xBF;
            results.Check("策略文件：UTF-8 带 BOM（PowerShell 5.1 可读）", hasBom);

            var policyText = File.ReadAllText(policyFile, Encoding.UTF8);
            results.Check("策略文件：含 # 注释头", policyText.Contains('#'));
            results.Check("策略文件：含正确的 root= 设备路径", HasLine(policyText, "root=" + expectedRootDevicePath), expectedRootDevicePath);
            results.Check(
                "策略文件：所有 root= 都是 NT 设备路径",
                ReadDirectiveLines(policyText, "root=").Count > 0 &&
                ReadDirectiveLines(policyText, "root=").All(value => value.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)));

            // ---------- 4a. B21 文件操作规则 ----------
    

            // ---------- 4b. 盒子初始化状态文件（UI 的“初始化中/已保护/异常”来源） ----------
            var boxStatusFile = EncClicent.Agent.Protection.BoxSweepStatus.GetPath(policyFile);
            var fakeSweep = new BoxSweepView
            {
                State = BoxSweepState.Active,
                RootCount = 1,
                TotalFiles = 3,
                ScannedFiles = 3,
                ConvertedFiles = 1,
                UpdatedUtc = DateTimeOffset.UtcNow,
            };
            File.WriteAllText(boxStatusFile, JsonSerializer.Serialize(fakeSweep, EncJson.Pretty), Encoding.UTF8);
            var sweepView = EncClicent.Agent.Protection.BoxSweepStatus.Read(
                policyFile,
                new DeviceStatus { DriverRunning = true, KeyServiceRunning = true },
                rootsReply.Policy,
                log);
            results.Check("BoxSweep：读取 Active 状态", sweepView.State == BoxSweepState.Active, sweepView.State.ToString());
            results.Check("BoxSweep：读取扫描进度", sweepView.TotalFiles == 3 && sweepView.ScannedFiles == 3, $"{sweepView.ScannedFiles}/{sweepView.TotalFiles}");
            File.Delete(boxStatusFile);
            // ---------- 5. 未签名应用：申请 -> 上传 -> 验证 -> 待审批 ----------
            var appsDirectory = Path.Combine(paths.DataDirectory, "apps");
            Directory.CreateDirectory(appsDirectory);

            var unsignedExe = Path.Combine(appsDirectory, "selftest-unsigned.exe");
            WriteFakeUnsignedExe(unsignedExe, seed: 1);
            var unsignedSha = AppIdentityFactory.ComputeSha256(unsignedExe);
            var unsignedDevicePath = PolicyPath.ToDevicePath(unsignedExe);

            var created = await client
                .SendAsync<CreateApprovalReply>(
                    AgentCommand.CreateApproval,
                    new CreateApprovalPayload
                    {
                        ImagePath = unsignedExe,
                        Scope = AccessScope.ReadWrite,
                        Reason = "自测：验证未签名应用进入待审批",
                        FilePath = Path.Combine(boxDirectory, "demo.enc"),
                        RequestedBy = "selftest",
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("CreateApproval：返回申请", created.Request is not null);
            results.Check("CreateApproval：未签名 → PendingReview", created.Request!.State == ApprovalState.PendingReview, created.Request.State.ToString());
            results.Check("CreateApproval：SHA-256 计算正确", created.Request.Identity.Sha256 == unsignedSha, created.Request.Identity.Sha256);
            results.Check("CreateApproval：识别为未签名", !created.Request.Identity.IsSigned);
            results.Check("CreateApproval：进度 100", created.Request.Progress == 100, created.Request.Progress.ToString(CultureInfo.InvariantCulture));
            results.Check("CreateApproval：状态文本非空", created.Request.StatusText.Length > 0, created.Request.StatusText);

            var snapshotAfterCreate = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check(
                "CreateApproval：申请已进入快照",
                snapshotAfterCreate.Approvals.Any(request => request.RequestId == created.Request.RequestId));
            var policyAfterPending = File.ReadAllText(policyFile, Encoding.UTF8);
            results.Check(
                "CreateApproval：待审批应用尚未进入 trusted=",
                !HasLine(policyAfterPending, "trusted=" + unsignedDevicePath));

            // ---------- 6. 审批允许 -> ManagedApp -> 策略生效 ----------
            var approved = await client
                .SendAsync<DecideApprovalReply>(
                    AgentCommand.DecideApproval,
                    new DecideApprovalPayload
                    {
                        RequestId = created.Request.RequestId,
                        Approve = true,
                        Scope = AccessScope.ReadWrite,
                        Reason = "自测：管理员允许",
                        OperatorName = "selftest-approver",
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("DecideApproval：状态 Allowed", approved.Request.State == ApprovalState.Allowed, approved.Request.State.ToString());
            results.Check("DecideApproval：生成 ManagedApp", approved.App is not null && approved.App.IsActive);
            results.Check("DecideApproval：范围 ReadWrite", approved.App?.Scope == AccessScope.ReadWrite, approved.App?.Scope.ToString() ?? "(null)");
            results.Check("DecideApproval：来源 Explicit", approved.App?.Source == AppSource.Explicit, approved.App?.Source.ToString() ?? "(null)");
            results.Check("DecideApproval：操作者记录", approved.App?.Operator == "selftest-approver", approved.App?.Operator ?? "");
            results.Check("DecideApproval：政策版本>=1", approved.App?.PolicyVersion >= 1);
            firstAcknowledgedDecisionId = approved.App?.DecisionId ?? "";

            var snapshotAfterApprove = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check(
                "ManagedApp：快照中已生效",
                snapshotAfterApprove.ManagedApps.Any(app =>
                    app.DecisionId == firstAcknowledgedDecisionId && app.Verdict == AppVerdict.Allow && app.IsActive));

            var policyAfterApprove = File.ReadAllText(policyFile, Encoding.UTF8);
            results.Check("策略文件：审批后含应用 trusted= 路径", HasLine(policyAfterApprove, "trusted=" + unsignedDevicePath), unsignedDevicePath);
            results.Check(
                "策略文件：同时含 root= 与 trusted=",
                ReadDirectiveLines(policyAfterApprove, "root=").Count > 0 &&
                ReadDirectiveLines(policyAfterApprove, "trusted=").Count > 0);
            results.Check(
                "策略文件：所有 trusted= 都是 NT 设备路径",
                ReadDirectiveLines(policyAfterApprove, "trusted=").All(value => value.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)));
            results.Check("策略文件：无重复指令行", !HasDuplicateDirectiveLines(policyAfterApprove));

            // ---------- 7. 拒绝流程 + 拒绝指纹缓存 ----------
            var deniedExe = Path.Combine(appsDirectory, "selftest-denied.exe");
            WriteFakeUnsignedExe(deniedExe, seed: 2);
            var deniedSha = AppIdentityFactory.ComputeSha256(deniedExe);

            var createdDenied = await client
                .SendAsync<CreateApprovalReply>(
                    AgentCommand.CreateApproval,
                    new CreateApprovalPayload { ImagePath = deniedExe, Reason = "自测：待拒绝应用" },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("CreateApproval（第二个）：待审批", createdDenied.Request.State == ApprovalState.PendingReview, createdDenied.Request.State.ToString());

            var denied = await client
                .SendAsync<DecideApprovalReply>(
                    AgentCommand.DecideApproval,
                    new DecideApprovalPayload
                    {
                        RequestId = createdDenied.Request.RequestId,
                        Approve = false,
                        Reason = "自测：明确拒绝",
                        OperatorName = "selftest-approver",
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("DecideApproval（拒绝）：状态 Denied", denied.Request.State == ApprovalState.Denied, denied.Request.State.ToString());
            results.Check("DecideApproval（拒绝）：不生成 ManagedApp", denied.App is null);

            var deniedAgain = await client
                .SendAsync<CreateApprovalReply>(
                    AgentCommand.CreateApproval,
                    new CreateApprovalPayload { ImagePath = deniedExe, Reason = "自测：再次申请应被指纹缓存拒绝" },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("CreateApproval（再次）：命中拒绝指纹 → Denied", deniedAgain.Request.State == ApprovalState.Denied, deniedAgain.Request.State.ToString());
            results.Check(
                "CreateApproval（再次）：说明包含拒绝原因",
                deniedAgain.Message.Contains("拒绝", StringComparison.Ordinal) &&
                deniedAgain.Request.VerdictReason.Contains("拒绝", StringComparison.Ordinal),
                deniedAgain.Request.VerdictReason);

            var snapshotAfterDeny = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check(
                "拒绝指纹：服务端策略快照包含被拒 SHA-256",
                snapshotAfterDeny.ServerPolicy?.DeniedSha256.Contains(deniedSha, StringComparer.OrdinalIgnoreCase) == true);

            // ---------- 8. 审计查询 / 过滤 / 哈希链 ----------
            var auditReply = await client
                .SendAsync<AuditQueryReply>(AgentCommand.QueryAudit, new AuditQuery { Take = 1000 }, cancellationToken)
                .ConfigureAwait(false);

            var audit = auditReply.Result;
            results.Check("QueryAudit：链状态 Valid", audit.ChainState == AuditChainState.Valid, audit.ChainMessage);
            results.Check("QueryAudit：有事件", audit.Events.Count > 0, audit.Events.Count.ToString(CultureInfo.InvariantCulture));
            results.Check("QueryAudit：含 Auth 类别", audit.Events.Any(item => item.Category == AuditCategory.Auth));
            results.Check("QueryAudit：含 AppApproval 类别", audit.Events.Any(item => item.Category == AuditCategory.AppApproval));
            results.Check("QueryAudit：含 Policy 类别", audit.Events.Any(item => item.Category == AuditCategory.Policy));
            results.Check("QueryAudit：含 Device 类别", audit.Events.Any(item => item.Category == AuditCategory.Device));
            results.Check(
                "QueryAudit：最新在前（序号降序）",
                audit.Events.Zip(audit.Events.Skip(1)).All(pair => pair.First.Sequence > pair.Second.Sequence));

            var filteredByCategory = await client
                .SendAsync<AuditQueryReply>(AgentCommand.QueryAudit, new AuditQuery { Category = AuditCategory.Policy, Take = 100 }, cancellationToken)
                .ConfigureAwait(false);
            results.Check(
                "QueryAudit：类别过滤有效",
                filteredByCategory.Result.Events.Count > 0 &&
                filteredByCategory.Result.Events.All(item => item.Category == AuditCategory.Policy));

            var filteredBySearch = await client
                .SendAsync<AuditQueryReply>(AgentCommand.QueryAudit, new AuditQuery { Search = "拒绝", Take = 100 }, cancellationToken)
                .ConfigureAwait(false);
            results.Check(
                "QueryAudit：关键字过滤有效",
                filteredBySearch.Result.Events.Count > 0 &&
                filteredBySearch.Result.Events.All(item =>
                    item.Action.Contains("拒绝", StringComparison.Ordinal) ||
                    item.Target.Contains("拒绝", StringComparison.Ordinal) ||
                    item.Actor.Contains("拒绝", StringComparison.Ordinal) ||
                    item.Detail.Contains("拒绝", StringComparison.Ordinal)));

            var filteredFromFuture = await client
                .SendAsync<AuditQueryReply>(
                    AgentCommand.QueryAudit,
                    new AuditQuery { FromUtc = DateTimeOffset.UtcNow.AddMinutes(10), Take = 100 },
                    cancellationToken)
                .ConfigureAwait(false);
            results.Check("QueryAudit：起始时间过滤有效", filteredFromFuture.Result.Events.Count == 0);

            var auditFiles = Directory.GetFiles(paths.AuditDirectory, "audit-*.jsonl");
            results.Check("审计：JSONL 文件存在", auditFiles.Length > 0, string.Join(",", auditFiles.Select(Path.GetFileName)));
            var chainIndependent = VerifyAuditChainFromDisk(paths.AuditDirectory, out var chainDetail);
            results.Check("审计：磁盘哈希链独立重算一致", chainIndependent, chainDetail);

            scannedBeforeRestart = audit.TotalScanned;
            maxSequenceBeforeRestart = audit.Events.Count > 0 ? audit.Events.Max(item => item.Sequence) : 0;

            // ---------- 9. 管理员直接添加 / 移除已授权应用 ----------
            var addedExe = Path.Combine(appsDirectory, "selftest-added.exe");
            WriteFakeUnsignedExe(addedExe, seed: 3);
            var addedDevicePath = PolicyPath.ToDevicePath(addedExe);

            var added = await client
                .SendAsync<AddManagedAppReply>(
                    AgentCommand.AddManagedApp,
                    new AddManagedAppPayload
                    {
                        ImagePath = addedExe,
                        Scope = AccessScope.ReadOnly,
                        Reason = "自测：管理员直接添加",
                        OperatorName = "selftest-admin",
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("AddManagedApp：开发模式直接允许", added.Verdict == AppVerdict.Allow && added.App is not null, added.Verdict.ToString());
            results.Check("AddManagedApp：只读范围记录", added.App?.Scope == AccessScope.ReadOnly);

            var snapshotAfterAdd = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check(
                "AddManagedApp：快照中出现新应用",
                added.App is not null && snapshotAfterAdd.ManagedApps.Any(app => app.DecisionId == added.App.DecisionId));
            results.Check(
                "AddManagedApp：策略文件出现新 trusted=",
                HasLine(File.ReadAllText(policyFile, Encoding.UTF8), "trusted=" + addedDevicePath));

            var removed = await client
                .SendAsync<RemoveManagedAppReply>(
                    AgentCommand.RemoveManagedApp,
                    new RemoveManagedAppPayload { DecisionId = added.App!.DecisionId, OperatorName = "selftest-admin" },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("RemoveManagedApp：移除成功", removed.Removed);
            var snapshotAfterRemove = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check(
                "RemoveManagedApp：快照中已消失",
                snapshotAfterRemove.ManagedApps.All(app => app.DecisionId != added.App.DecisionId));
            results.Check(
                "RemoveManagedApp：策略文件不再包含该 trusted=",
                !HasLine(File.ReadAllText(policyFile, Encoding.UTF8), "trusted=" + addedDevicePath));

            // ---------- 10. RefreshPolicy ----------
            var versionBeforeRefresh = snapshotAfterRemove.Policy.LocalVersion;
            var refreshed = await client
                .SendAsync<RefreshPolicyReply>(AgentCommand.RefreshPolicy, null, cancellationToken)
                .ConfigureAwait(false);

            results.Check("RefreshPolicy：非 Error 状态", refreshed.Policy.State != PolicyApplyState.Error, refreshed.Policy.State.ToString());
            results.Check(
                "RefreshPolicy：本地策略版本递增",
                refreshed.Policy.LocalVersion > versionBeforeRefresh,
                $"{versionBeforeRefresh} -> {refreshed.Policy.LocalVersion}");
            results.Check("RefreshPolicy：WrittenUtc 非空", refreshed.Policy.WrittenUtc is not null);
            results.Check("RefreshPolicy：策略文件仍在", File.Exists(policyFile));

            // ---------- 11. 远程服务端“尚未接入”必须返回明确错误 ----------
            var remotePreferences = await client
                .SendAsync<SetPreferencesReply>(
                    AgentCommand.SetPreferences,
                    new SetPreferencesPayload
                    {
                        TenantId = "dev-tenant",
                        ServerUrl = "https://127.0.0.1:7443",
                        OfflineTtlHours = 24,
                        OperatorName = "selftest",
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("SetPreferences：配置为远程模式", remotePreferences.Config.ServerMode == ServerMode.Remote, remotePreferences.Config.ServerMode.ToString());
            var snapshotRemote = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check("远程模式：不再展示伪造的服务端策略快照", snapshotRemote.ServerPolicy is null);
            results.Check("远程模式：设备状态标记不可达", !snapshotRemote.Status.ServerReachable);

            var remoteError = await CaptureAgentErrorAsync(
                () => client!.SendAsync<CreateApprovalReply>(
                    AgentCommand.CreateApproval,
                    new CreateApprovalPayload { ImagePath = unsignedExe },
                    cancellationToken)).ConfigureAwait(false);

            results.Check(
                "远程模式：CreateApproval 返回 not_implemented 且说明尚未接入",
                remoteError is not null &&
                remoteError.Code == "not_implemented" &&
                remoteError.Message.Contains("尚未接入", StringComparison.Ordinal),
                remoteError?.Message ?? "(没有抛错——说明可能在假装成功)");

            var localPreferences = await client
                .SendAsync<SetPreferencesReply>(
                    AgentCommand.SetPreferences,
                    new SetPreferencesPayload { TenantId = "dev-tenant", ServerUrl = "", OfflineTtlHours = 24, OperatorName = "selftest" },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check("SetPreferences：切回本地模拟服务", localPreferences.Config.ServerMode == ServerMode.Mock, localPreferences.Config.ServerMode.ToString());
            var snapshotMock = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check("本地模拟服务：重新签发策略快照", snapshotMock.ServerPolicy is not null);

            // ---------- 12. 协议层错误必须是结构化回复 ----------
            var unknownCommandPayload = JsonSerializer.SerializeToUtf8Bytes(
                new { protocolVersion = ProductInfo.PipeProtocolVersion, requestId = "raw-unknown", command = "NoSuchCommand" },
                EncJson.Compact);
            var unknownReply = await RawRequestAsync(pipeName, unknownCommandPayload, cancellationToken).ConfigureAwait(false);
            results.Check(
                "未知命令：结构化 protocol_error",
                unknownReply is not null &&
                !unknownReply.Success &&
                unknownReply.ErrorCode == "protocol_error" &&
                unknownReply.RequestId == "raw-unknown",
                unknownReply?.Error ?? "(null)");

            var versionMismatchPayload = JsonSerializer.SerializeToUtf8Bytes(
                new AgentEnvelope
                {
                    ProtocolVersion = 999,
                    RequestId = "raw-mismatch",
                    Command = AgentCommand.Ping,
                },
                EncJson.Compact);
            var mismatchReply = await RawRequestAsync(pipeName, versionMismatchPayload, cancellationToken).ConfigureAwait(false);
            results.Check(
                "协议版本不匹配：结构化 protocol_mismatch",
                mismatchReply is not null &&
                !mismatchReply.Success &&
                mismatchReply.ErrorCode == "protocol_mismatch" &&
                mismatchReply.RequestId == "raw-mismatch",
                mismatchReply?.Error ?? "(null)");

            // ---------- 13. 数据目录产物 ----------
            results.Check("数据目录：agent.log 存在", File.Exists(paths.LogPath), paths.LogPath);
            results.Check("数据目录：agent.config.json 存在", File.Exists(paths.ConfigPath), paths.ConfigPath);
            results.Check("数据目录：agent.state.json 存在", File.Exists(paths.StatePath), paths.StatePath);
            results.Check("数据目录：audit 目录含 JSONL", auditFiles.Length > 0);
            results.Check("数据目录：policy.txt 存在", File.Exists(policyFile), policyFile);

            var configOnDisk = JsonSerializer.Deserialize<AgentConfig>(File.ReadAllText(paths.ConfigPath, Encoding.UTF8), EncJson.Pretty);
            results.Check("配置落盘：设备 ID 与快照一致", configOnDisk?.DeviceId == deviceId, configOnDisk?.DeviceId ?? "(null)");
            results.Check(
                "配置落盘：保护根目录已保存",
                configOnDisk?.BoxRootDosPaths.Contains(boxDirectory, StringComparer.OrdinalIgnoreCase) == true);

            var stateOnDisk = JsonSerializer.Deserialize<AgentState>(File.ReadAllText(paths.StatePath, Encoding.UTF8), EncJson.Pretty);
            results.Check("状态落盘：ManagedApp 已持久化", stateOnDisk?.ManagedApps.Any(app => app.IsActive) == true);
            results.Check("状态落盘：拒绝指纹已持久化", stateOnDisk?.DeniedSha256.Contains(deniedSha, StringComparer.OrdinalIgnoreCase) == true);

            // agent.log 在整个进程生命周期里都被 AgentLog 以 FileShare.ReadWrite 打开，读取时
            // 必须同样允许写共享，否则 File.ReadAllText（默认只共享读）会报 sharing violation。
            string logText;
            using (var logStream = new FileStream(paths.LogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var logReader = new StreamReader(logStream, Encoding.UTF8))
            {
                logText = logReader.ReadToEnd();
            }

            results.Check(
                "日志：包含启动与管道监听记录",
                logText.Contains("Agent 启动完成", StringComparison.Ordinal) &&
                logText.Contains("命名管道开始监听", StringComparison.Ordinal));

            // ---------- 13b. 关闭开发模式后的权限校验（Windows 令牌 + 角色） ----------
            runtime.Config.DevMode = false;

            var downgradedLogin = await client
                .SendAsync<LoginReply>(
                    AgentCommand.Login,
                    new LoginRequest { UserName = "selftest-nonadmin", Role = UserRole.Administrator },
                    cancellationToken)
                .ConfigureAwait(false);

            results.Check(
                "权限：非开发模式下非管理员登录被降级为 User",
                downgradedLogin.Session!.Role == UserRole.User && !downgradedLogin.Session.IsWindowsAdmin,
                downgradedLogin.Session.Role.ToString());

            var unauthorized = await CaptureAgentErrorAsync(
                () => client!.SendAsync<SetBoxRootsReply>(
                    AgentCommand.SetBoxRoots,
                    new SetBoxRootsPayload { DosPaths = new List<string> { boxDirectory } },
                    cancellationToken)).ConfigureAwait(false);

            results.Check(
                "权限：非开发模式 + 非管理员令牌修改根目录被拒绝",
                unauthorized is not null &&
                unauthorized.Code == "unauthorized" &&
                unauthorized.Message.Contains("管理员", StringComparison.Ordinal),
                unauthorized?.Message ?? "(没有拒绝)");

            runtime.Config.DevMode = true;

            var relogin = await client
                .SendAsync<LoginReply>(
                    AgentCommand.Login,
                    new LoginRequest { UserName = "selftest", TenantId = "dev-tenant", Role = UserRole.Approver },
                    cancellationToken)
                .ConfigureAwait(false);
            results.Check("权限：恢复开发模式后重新登录", relogin.Session!.Role == UserRole.Approver);

            // ---------- 14. 重启：配置/状态/审计链恢复 ----------
            await client.DisposeAsync().ConfigureAwait(false);
            client = null;

            await runtime.StopAsync().ConfigureAwait(false);
            await runtime.DisposeAsync().ConfigureAwait(false);
            runtime = null;

            runtime = AgentRuntime.Create(paths, selftestOptions, log);
            await runtime.StartAsync(cancellationToken).ConfigureAwait(false);

            client = new AgentPipeClient(pipeName);
            await client.ConnectAsync(TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);

            var snapshotAfterRestart = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check("重启：设备 ID 持久不变", snapshotAfterRestart.Status.DeviceId == deviceIdBeforeRestart, snapshotAfterRestart.Status.DeviceId);
            results.Check("重启：会话已恢复", snapshotAfterRestart.Session is not null, snapshotAfterRestart.Session?.UserName ?? "(null)");
            results.Check(
                "重启：已授权应用已恢复",
                snapshotAfterRestart.ManagedApps.Count == 1 &&
                snapshotAfterRestart.ManagedApps[0].DecisionId == firstAcknowledgedDecisionId,
                snapshotAfterRestart.ManagedApps.Count.ToString(CultureInfo.InvariantCulture));

            var auditAfterRestart = (await client
                    .SendAsync<AuditQueryReply>(AgentCommand.QueryAudit, new AuditQuery { Take = 20 }, cancellationToken)
                    .ConfigureAwait(false))
                .Result;

            results.Check("重启：审计链仍 Valid", auditAfterRestart.ChainState == AuditChainState.Valid, auditAfterRestart.ChainMessage);
            results.Check(
                "重启：审计攻击面（扫描总数）继续增长",
                auditAfterRestart.TotalScanned > scannedBeforeRestart,
                $"{scannedBeforeRestart} -> {auditAfterRestart.TotalScanned}");
            results.Check(
                "重启：链尾序号大于重启前",
                auditAfterRestart.Events.Count > 0 && auditAfterRestart.Events.Max(item => item.Sequence) > maxSequenceBeforeRestart);
            results.Check(
                "重启：策略文件继续由重启后的 Agent 维护",
                File.Exists(policyFile) && HasLine(File.ReadAllText(policyFile, Encoding.UTF8), "root=" + expectedRootDevicePath));

            // ---------- 15. 注销会话 ----------
            var logout = await client
                .SendAsync<LogoutReply>(AgentCommand.Logout, new LogoutRequest { UserName = "selftest" }, cancellationToken)
                .ConfigureAwait(false);
            results.Check("Logout：注销成功", logout.LoggedOut, logout.Message);

            var snapshotAfterLogout = (await client.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).Snapshot;
            results.Check("Logout：快照中会话已清空", snapshotAfterLogout.Session is null);
        }
        catch (Exception exception)
        {
            results.Fail("自测流程执行完毕（未出现未捕获异常）", exception.GetType().Name + "：" + exception.Message);
            log.Error("自测过程中出现未捕获异常", exception);
        }
        finally
        {
            if (client is not null)
            {
                try
                {
                    await client.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    log.Warn("自测清理：释放管道客户端失败：" + exception.Message);
                }
            }

            if (runtime is not null)
            {
                try
                {
                    await runtime.StopAsync().ConfigureAwait(false);
                    await runtime.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    log.Warn("自测清理：停止 Agent 失败：" + exception.Message);
                }
            }
        }

        results.PrintSummary(paths.DataDirectory, policyFile, paths.AuditDirectory, paths.LogPath);
        return results.Failed == 0 ? 0 : 1;
    }

    // ---------------------------------------------------------------- 断言集

    private sealed class AssertionSet
    {
        private readonly List<(string Name, bool Ok, string Detail)> _items = new();

        public int Passed => _items.Count(item => item.Ok);

        public int Failed => _items.Count(item => !item.Ok);

        public void Check(string name, bool condition, string detail = "")
        {
            _items.Add((name, condition, detail));

            if (condition)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.Write("PASS  ");
                Console.ResetColor();
                Console.WriteLine(lineWithDetail(name, detail));
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.Write("FAIL  ");
                Console.ResetColor();
                Console.WriteLine(lineWithDetail(name, detail));
            }
        }

        public void Fail(string name, string detail) => Check(name, condition: false, detail);

        public void PrintSummary(string dataDirectory, string policyFile, string auditDirectory, string logFile)
        {
            Console.WriteLine();
            Console.WriteLine(new string('-', 72));

            if (Failed == 0)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"SELFTEST PASS {Passed}/{_items.Count}");
                Console.ResetColor();
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"SELFTEST FAIL {Failed}/{_items.Count}（通过 {Passed}）");
                Console.ResetColor();
                Console.WriteLine("失败项：");

                foreach (var item in _items.Where(item => !item.Ok).Take(20))
                {
                    Console.WriteLine($"  - {item.Name}：{item.Detail}");
                }
            }

            Console.WriteLine($"数据目录：{dataDirectory}");
            Console.WriteLine($"策略文件：{policyFile}");
            Console.WriteLine($"审计目录：{auditDirectory}");
            Console.WriteLine($"运行日志：{logFile}");
            Console.WriteLine("（临时数据目录默认保留，便于验收检查。）");
        }

        private static string lineWithDetail(string name, string detail) =>
            string.IsNullOrWhiteSpace(detail) ? name : $"{name}  [{detail}]";
    }

    // ---------------------------------------------------------------- 辅助方法

    /// <summary>写一个“像 PE 但不是合法签名”的假应用（MZ 头 + 固定随机内容），用于验证未签名/待审批链路。</summary>
    private static void WriteFakeUnsignedExe(string path, int seed)
    {
        var bytes = new byte[64 * 1024];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';

        var random = new Random(seed);
        random.NextBytes(bytes.AsSpan(2));

        File.WriteAllBytes(path, bytes);
    }

    /// <summary>路径比较：全路径 + 去掉尾部反斜杠 + 忽略大小写。</summary>
    private static bool SamePath(string? left, string? right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
        {
            return false;
        }

        string a;
        string b;

        try
        {
            a = Path.GetFullPath(left).TrimEnd('\\');
            b = Path.GetFullPath(right).TrimEnd('\\');
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>读取 policy.txt 里指定前缀的取值行。</summary>
    private static List<string> ReadDirectiveLines(string policyText, string prefix)
    {
        var values = new List<string>();

        foreach (var rawLine in policyText.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r').Trim();

            if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                values.Add(line[prefix.Length..].Trim());
            }
        }

        return values;
    }

    private static bool HasLine(string policyText, string expectedLine) =>
        policyText
            .Split('\n')
            .Select(line => line.TrimEnd('\r').Trim())
            .Any(line => string.Equals(line, expectedLine, StringComparison.OrdinalIgnoreCase));

    private static bool HasDuplicateDirectiveLines(string policyText)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawLine in policyText.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r').Trim();

            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            if (!seen.Add(line))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// 不经过 Agent 的查询逻辑，自己读 JSONL 重算哈希链。这样“查询说 Valid”
    /// 和“文件本身自洽”是两条独立证据，不会被同一个 bug 同时骗过。
    /// </summary>
    private static bool VerifyAuditChainFromDisk(string auditDirectory, out string detail)
    {
        detail = "";

        if (!Directory.Exists(auditDirectory))
        {
            detail = "审计目录不存在";
            return false;
        }

        var files = Directory
            .GetFiles(auditDirectory, "audit-*.jsonl")
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        long expectedSequence = 1;
        var expectedPreviousHash = "";
        var count = 0;

        foreach (var file in files)
        {
            foreach (var line in File.ReadLines(file, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                AuditEvent record;

                try
                {
                    record = JsonSerializer.Deserialize<AuditEvent>(line, EncJson.Compact)
                             ?? throw new JsonException("反序列化结果为空");
                }
                catch (JsonException exception)
                {
                    detail = $"{Path.GetFileName(file)} 含无法解析的行：{exception.Message}";
                    return false;
                }

                if (record.Sequence != expectedSequence)
                {
                    detail = $"序号断点：期望 {expectedSequence}，实际 {record.Sequence}";
                    return false;
                }

                if (!string.Equals(record.PrevHash, expectedPreviousHash, StringComparison.Ordinal))
                {
                    detail = $"PrevHash 断点：序号 {record.Sequence}";
                    return false;
                }

                var recomputed = AuditLog.ComputeHash(record);

                if (!string.Equals(recomputed, record.Hash, StringComparison.OrdinalIgnoreCase))
                {
                    detail = $"哈希不匹配：序号 {record.Sequence}";
                    return false;
                }

                expectedSequence++;
                expectedPreviousHash = record.Hash;
                count++;
            }
        }

        detail = count > 0 ? $"已独立重算 {count} 条" : "没有可校验的事件";
        return count > 0;
    }

    /// <summary>用原生管道客户端发一帧原始 JSON（用于验证未知命令/协议版本错误的回复形状）。</summary>
    private static async Task<AgentReply?> RawRequestAsync(string pipeName, byte[] payload, CancellationToken cancellationToken)
    {
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync((int)TimeSpan.FromSeconds(10).TotalMilliseconds, cancellationToken).ConfigureAwait(false);
        await PipeFraming.WriteFrameAsync(pipe, payload, cancellationToken).ConfigureAwait(false);
        var replyBytes = await PipeFraming.ReadFrameAsync(pipe, ProductInfo.MaxPipeFrameBytes, cancellationToken).ConfigureAwait(false);

        if (replyBytes is null)
        {
            return null;
        }

        return JsonSerializer.Deserialize<AgentReply>(replyBytes, EncJson.Compact);
    }

    /// <summary>
    /// 捕获预期内的错误。注意：UI 侧 AgentPipeClient 抛的是
    /// <see cref="EncClicent.Contracts.Ipc.AgentException"/>（契约层定义的跨进程异常），
    /// 不是 Agent 内部的同名类型——两者不要混用。
    /// </summary>
    private static async Task<EncClicent.Contracts.Ipc.AgentException?> CaptureAgentErrorAsync(Func<Task> action)
    {
        try
        {
            await action().ConfigureAwait(false);
            return null;
        }
        catch (EncClicent.Contracts.Ipc.AgentException exception)
        {
            return exception;
        }
    }
}
