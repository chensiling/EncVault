using System.Diagnostics;
using System.Text;
using System.Text.Json;
using EncClicent.Agent.Native;
using EncClicent.Agent.Protection;
using EncClicent.Contracts;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Json;
using EncClicent.Contracts.Models;
using EncClicent.Contracts.Util;

namespace EncClicent.Agent;

/// <summary>
/// Agent 的全部业务命令（与 <see cref="AgentCommand"/> 一一对应）。
/// 分成单独的 partial 文件，是为了让组合根（AgentRuntime.cs）和业务实现
/// 各自可读；两者共享同一个实例和锁。
/// </summary>
internal sealed partial class AgentRuntime
{    private readonly Dictionary<string, (string Token, long ExpiresUnix)> _serverDecryptTokens = new();
    private readonly object _serverDecryptTokenSync = new();
    /// <summary>连通性/版本探测。</summary>
    public PingReply Ping(PingRequest request)
    {
        var clientVersion = string.IsNullOrWhiteSpace(request.ClientVersion) ? "未知" : request.ClientVersion;
        _log.Info($"Ping：客户端版本 {clientVersion}，Agent 版本 {ProductInfo.Version}，协议 v{ProductInfo.PipeProtocolVersion}");

        return new PingReply
        {
            AgentVersion = ProductInfo.Version,
            AgentUtc = DateTimeOffset.UtcNow,
            ProtocolVersion = ProductInfo.PipeProtocolVersion,
            PipeName = EffectivePipeName,
            AgentMode = AgentMode,
            DevMode = Config.DevMode,
        };
    }

    /// <summary>本地登录（MVP）：记录会话；角色不能突破 Windows 令牌（非管理员提升级角色会被降级）。</summary>
    public LoginReply Login(PipeClientIdentity caller, LoginRequest request)
    {
        var session = new LoginSession
        {
            UserName = string.IsNullOrWhiteSpace(request.UserName) ? Environment.UserName : request.UserName.Trim(),
            TenantId = string.IsNullOrWhiteSpace(request.TenantId) ? Config.TenantId : request.TenantId.Trim(),
            Role = request.Role,
            IsWindowsAdmin = caller.IsAdministrator,
            LoginUtc = DateTimeOffset.UtcNow,
            DevMode = Config.DevMode,
        };

        if (!caller.IsAdministrator && session.Role != UserRole.User)
        {
            if (Config.DevMode)
            {
                // 自测/演示必须能在非管理员令牌下走完审批；但要在会话里明确标记，
                // 不能让界面误以为这是真实的管理员授权。
                session.Message = "开发模式登录：申请的审批/管理员角色仅用于本地演示，调用者 Windows 令牌不是管理员。";
            }
            else
            {
                session.Role = UserRole.User;
                session.Message = "登录成功，但角色已降级为普通用户：非管理员 Windows 令牌不能获得审批/管理员角色。";
            }
        }
        else
        {
            session.Message = caller.IsAdministrator
                ? "登录成功（Windows 管理员令牌已核实）。"
                : "登录成功（普通用户）。";
        }

        lock (_stateSync)
        {
            State.Session = session;
            SaveStateLocked();
        }

        Audit(
            AuditCategory.Auth,
            "本地登录",
            session.UserName,
            Config.DeviceId,
            Environment.MachineName,
            "成功",
            $"角色={session.Role}；Windows管理员={session.IsWindowsAdmin}；开发模式={session.DevMode}；调用者={caller.Describe()}；{session.Message}");

        _log.Info($"登录：{session.UserName}（角色 {session.Role}，Windows 管理员={session.IsWindowsAdmin}，开发模式={session.DevMode}）");

        return new LoginReply
        {
            Session = session,
            Snapshot = BuildSnapshot(caller),
        };
    }

    /// <summary>注销会话。</summary>
    public LogoutReply Logout(LogoutRequest request, PipeClientIdentity caller)
    {
        string? userName;
        var hadSession = false;

        lock (_stateSync)
        {
            userName = State.Session?.UserName;
            hadSession = State.Session is not null;
            State.Session = null;

            if (hadSession)
            {
                SaveStateLocked();
            }
        }

        var actor = userName ?? (string.IsNullOrWhiteSpace(request.UserName) ? caller.Describe() : request.UserName!);

        if (hadSession)
        {
            Audit(AuditCategory.Auth, "注销", actor, Config.DeviceId, Environment.MachineName, "成功", $"调用者={caller.Describe()}");
        }

        return new LogoutReply
        {
            LoggedOut = true,
            Message = hadSession ? $"已注销 {actor}。" : "当前没有登录会话。",
        };
    }

    /// <summary>完整快照。</summary>
    public SnapshotReply GetSnapshot(PipeClientIdentity caller) => new()
    {
        Snapshot = BuildSnapshot(caller),
    };

    /// <summary>审计查询（含哈希链校验）。</summary>
    public AuditQueryReply QueryAudit(AuditQuery request) => new()
    {
        Result = _audit.Query(request),
    };

    /// <summary>
    /// 创建应用准入申请（Doc 12.5.3/12.5.4）：计算身份 -> Uploading -> Verifying ->
    /// Mock 决策。已拒绝指纹直接 Deny；签名应用自动 Allow；未签名转 PendingReview。
    /// 本地模拟服务不上传文件本体，状态文本里明确写出来，避免 UI 以为真上传了。
    /// </summary>
    public async Task<CreateApprovalReply> CreateApprovalAsync(
        PipeClientIdentity caller,
        CreateApprovalPayload payload,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(payload.ImagePath))
        {
            throw new AgentException("必须提供应用镜像路径（imagePath）。", "invalid_argument");
        }

        if (Config.ServerMode != ServerMode.Mock)
        {
            throw new AgentException(
                "远程服务端尚未接入（Doc 12.2/12.9）：应用上传与验证目前只能在本地模拟服务下完成。" +
                "请先在设置中清空服务端地址（SetPreferences.serverUrl 置空）。",
                "not_implemented");
        }

        if (!_identities.TryCreate(payload.ImagePath, out var identity, out var identityError))
        {
            throw new AgentException("无法计算应用身份：" + identityError, "invalid_argument");
        }

        var actor = string.IsNullOrWhiteSpace(payload.RequestedBy) ? SessionUserName() : payload.RequestedBy!.Trim();
        var now = DateTimeOffset.UtcNow;

        var request = new ApprovalRequest
        {
            RequestId = Guid.NewGuid().ToString(),
            CreatedUtc = now,
            UpdatedUtc = now,
            Identity = identity,
            FilePath = string.IsNullOrWhiteSpace(payload.FilePath) ? null : payload.FilePath,
            RequestedScope = payload.Scope,
            Reason = payload.Reason ?? "",
            State = ApprovalState.Uploading,
            StatusText = "正在上传镜像指纹（本地模拟服务：只计算 SHA-256，不上传文件本体）",
            Progress = 15,
            ProcessId = caller.ProcessId > 0 ? caller.ProcessId.ToString() : null,
        };

        bool deniedFingerprint;

        lock (_stateSync)
        {
            deniedFingerprint = State.DeniedSha256.Contains(identity.Sha256, StringComparer.OrdinalIgnoreCase);
            State.Approvals.Add(request);
            SaveStateLocked();
        }

        Audit(
            AuditCategory.AppApproval,
            "应用准入申请",
            actor,
            Config.DeviceId,
            identity.ImagePath,
            deniedFingerprint ? "拒绝" : "上传中",
            $"SHA-256={identity.Sha256}；签名={identity.SignerShort}；范围={payload.Scope}；" +
            $"理由={payload.Reason}；来源={payload.FilePath ?? "(用户主动预申请)"}");

        if (deniedFingerprint)
        {
            lock (_stateSync)
            {
                request.State = ApprovalState.Denied;
                request.Progress = 100;
                request.StatusText = "该应用指纹已被拒绝（命中本地拒绝缓存）";
                request.VerdictReason = "本地拒绝缓存命中：同一 SHA-256 曾被管理员拒绝";
                request.Operator = "自动验证";
                request.DecisionId = NewDecisionId();
                request.UpdatedUtc = DateTimeOffset.UtcNow;
                SaveStateLocked();
            }

            Audit(
                AuditCategory.AppApproval,
                "应用准入决策",
                "自动验证",
                Config.DeviceId,
                identity.ImagePath,
                "拒绝",
                "本地拒绝指纹命中，无需上传");

            return new CreateApprovalReply
            {
                Request = request,
                Message = "该应用的指纹已被拒绝，本次直接拒绝（不会重复上传）。",
            };
        }

        // ---- 上传阶段（模拟耗时，让 UI 能看到进度） ----
        await Task.Delay(TimeSpan.FromMilliseconds(60), cancellationToken).ConfigureAwait(false);

        lock (_stateSync)
        {
            request.State = ApprovalState.Verifying;
            request.Progress = 55;
            request.StatusText = "正在验证签名与应用信息（本地模拟服务）";
            request.UpdatedUtc = DateTimeOffset.UtcNow;
            SaveStateLocked();
        }

        Audit(
            AuditCategory.AppApproval,
            "应用上传完成",
            actor,
            Config.DeviceId,
            identity.ImagePath,
            "验证中",
            $"SHA-256={identity.Sha256}；大小={identity.FileSize} 字节");

        // ---- 验证阶段 ----
        await Task.Delay(TimeSpan.FromMilliseconds(60), cancellationToken).ConfigureAwait(false);

        string message;

        if (identity.IsSigned)
        {
            ManagedApp managedApp;
            PolicyView policy;

            lock (_stateSync)
            {
                request.State = ApprovalState.Allowed;
                request.Progress = 100;
                request.StatusText = "已自动允许（已签名应用，本地模拟服务验证签名者）";
                request.VerdictReason = "已签名应用：本地模拟服务验证签名者后自动允许";
                request.Operator = "自动验证";
                request.DecisionId = NewDecisionId();
                request.UpdatedUtc = DateTimeOffset.UtcNow;
                managedApp = CreateManagedAppLocked(identity, payload.Scope, AppSource.Explicit, "自动验证", request.VerdictReason);
                SaveStateLocked();
            }

            policy = RenderPolicy("自动允许已签名应用");
            Audit(
                AuditCategory.AppApproval,
                "应用准入决策",
                "自动验证",
                Config.DeviceId,
                identity.ImagePath,
                "允许",
                $"决策={managedApp.DecisionId}；签名者={identity.SignerShort}；策略版本={policy.LocalVersion}；策略状态={policy.State}");

            message = $"已签名应用自动允许（签名者：{identity.SignerShort}）。" + PolicySuffix(policy);
        }
        else
        {
            lock (_stateSync)
            {
                request.State = ApprovalState.PendingReview;
                request.Progress = 100;
                request.StatusText = "未签名应用等待管理员审批";
                request.VerdictReason = "未签名应用不能自动放行（本地模拟服务转人工审批）";
                request.Operator = "自动验证";
                request.UpdatedUtc = DateTimeOffset.UtcNow;
                SaveStateLocked();
            }

            Audit(
                AuditCategory.AppApproval,
                "应用准入决策",
                "自动验证",
                Config.DeviceId,
                identity.ImagePath,
                "待审批",
                "未签名应用转人工审批");

            message = "未签名应用已完成本地验证，等待管理员审批。";
        }

        return new CreateApprovalReply
        {
            Request = request,
            Message = message,
        };
    }

    /// <summary>审批允许/拒绝（Doc 12.5.8 状态机）：允许生成 ManagedApp 并重新渲染策略，拒绝写入拒绝指纹。</summary>
    public async Task<DecideApprovalReply> DecideApprovalAsync(
        PipeClientIdentity caller,
        DecideApprovalPayload payload,
        CancellationToken cancellationToken)
    {
        RequireApprover(caller, payload.Approve ? "允许应用" : "拒绝应用");

        if (string.IsNullOrWhiteSpace(payload.RequestId))
        {
            throw new AgentException("必须提供 requestId。", "invalid_argument");
        }

        ApprovalRequest? request;

        lock (_stateSync)
        {
            request = State.Approvals.FirstOrDefault(item => string.Equals(item.RequestId, payload.RequestId, StringComparison.Ordinal));
        }

        if (request is null)
        {
            throw new AgentException($"找不到审批申请：{payload.RequestId}（可能已被清理）。", "not_found");
        }

        if (request.IsFinal)
        {
            throw new AgentException($"该申请已处于终态（{request.State}），不能再次审批。", "invalid_argument");
        }

        if (request.State is not (ApprovalState.PendingReview or ApprovalState.Uploading or ApprovalState.Verifying))
        {
            throw new AgentException($"该申请当前状态为 {request.State}，不可审批。", "invalid_argument");
        }

        var actor = string.IsNullOrWhiteSpace(payload.OperatorName) ? SessionUserName() : payload.OperatorName!.Trim();
        var reason = payload.Reason ?? "";

        // 模拟服务端处理耗时。
        await Task.Delay(TimeSpan.FromMilliseconds(40), cancellationToken).ConfigureAwait(false);

        if (!payload.Approve)
        {
            lock (_stateSync)
            {
                request.State = ApprovalState.Denied;
                request.Progress = 100;
                request.StatusText = "已拒绝";
                request.Operator = actor;
                request.VerdictReason = reason;
                request.DecisionId = NewDecisionId();
                request.UpdatedUtc = DateTimeOffset.UtcNow;

                if (!State.DeniedSha256.Contains(request.Identity.Sha256, StringComparer.OrdinalIgnoreCase))
                {
                    State.DeniedSha256.Add(request.Identity.Sha256);
                }

                // 拒绝指纹也要反映到本地模拟服务的策略快照里（UI 读 ServerPolicy.DeniedSha256），
                // 因此重新签发一版；远程模式下 EnsureSnapshot 不会伪造快照。
                if (Config.ServerMode == ServerMode.Mock)
                {
                    _mockServer.EnsureSnapshot(Config, State, _catalog.GetDefaultAllowIds(), force: true);
                }

                SaveStateLocked();
            }

            Audit(
                AuditCategory.AppApproval,
                "审批拒绝应用",
                actor,
                Config.DeviceId,
                request.Identity.ImagePath,
                "拒绝",
                $"SHA-256={request.Identity.Sha256}；理由={reason}；申请={request.RequestId}");

            return new DecideApprovalReply
            {
                Request = request,
                App = null,
                Message = "已拒绝；该应用指纹加入本地拒绝缓存，后续申请将直接拒绝。",
            };
        }

        ManagedApp managedApp;
        PolicyView policy;

        lock (_stateSync)
        {
            request.State = ApprovalState.Allowed;
            request.Progress = 100;
            request.StatusText = "已允许";
            request.Operator = actor;
            request.VerdictReason = reason;
            request.DecisionId = string.IsNullOrWhiteSpace(request.DecisionId) ? NewDecisionId() : request.DecisionId;
            request.UpdatedUtc = DateTimeOffset.UtcNow;

            managedApp = CreateManagedAppLocked(request.Identity, payload.Scope, AppSource.Explicit, actor, reason);
            SaveStateLocked();
        }

        policy = RenderPolicy("审批允许应用");

        Audit(
            AuditCategory.AppApproval,
            "审批允许应用",
            actor,
            Config.DeviceId,
            request.Identity.ImagePath,
            "允许",
            $"决策={managedApp.DecisionId}；范围={managedApp.Scope}；来源={managedApp.Source}；" +
            $"策略版本={managedApp.PolicyVersion}；本地策略版本={policy.LocalVersion}；策略状态={policy.State}；理由={reason}");

        return new DecideApprovalReply
        {
            Request = request,
            App = managedApp,
            Message = "已允许该应用。" + PolicySuffix(policy),
        };
    }

    /// <summary>
    /// 申请人撤销仍在进行中的申请。终端用户没有审批权，但可以撤销自己提交的申请；
    /// 撤销只终止审批流，不改变任何已生效的授权策略。
    /// </summary>
    public Task<CancelApprovalReply> CancelApprovalAsync(
        PipeClientIdentity caller,
        CancelApprovalPayload payload,
        CancellationToken cancellationToken)
    {
        _ = cancellationToken;

        if (string.IsNullOrWhiteSpace(payload.RequestId))
        {
            throw new AgentException("必须提供 requestId。", "invalid_argument");
        }

        ApprovalRequest? request;

        lock (_stateSync)
        {
            request = State.Approvals.FirstOrDefault(
                item => string.Equals(item.RequestId, payload.RequestId, StringComparison.Ordinal));
        }

        if (request is null)
        {
            throw new AgentException($"找不到审批申请：{payload.RequestId}（可能已被清理）。", "not_found");
        }

        if (request.IsFinal)
        {
            throw new AgentException($"该申请已结束（{request.State}），不能撤销。", "invalid_argument");
        }

        var actor = string.IsNullOrWhiteSpace(payload.OperatorName)
            ? SessionUserName()
            : payload.OperatorName!.Trim();

        lock (_stateSync)
        {
            request.State = ApprovalState.Expired;
            request.Progress = 100;
            request.StatusText = "申请人已撤销";
            request.Operator = actor;
            request.VerdictReason = "申请人撤销";
            request.UpdatedUtc = DateTimeOffset.UtcNow;
            SaveStateLocked();
        }

        Audit(
            AuditCategory.AppApproval,
            "撤销应用申请",
            actor,
            Config.DeviceId,
            request.Identity.ImagePath,
            "撤销",
            $"申请={request.RequestId}；SHA-256={request.Identity.Sha256}；调用方={caller.Describe()}");

        return Task.FromResult(new CancelApprovalReply
        {
            Request = request,
            Message = "已撤销申请；审批流水线终止，未改变现有授权策略。",
        });
    }

    /// <summary>
    /// 管理员直接添加已授权应用（跳过在线验证）。非开发模式下未签名应用不允许
    /// 直接生效，转为待审批（AddManagedAppReply.Request 字段就是为这个场景留的）。
    /// </summary>
    public AddManagedAppReply AddManagedApp(PipeClientIdentity caller, AddManagedAppPayload payload)
    {
        RequireAdministrator(caller, "直接添加已授权应用");

        if (string.IsNullOrWhiteSpace(payload.ImagePath))
        {
            throw new AgentException("必须提供应用镜像路径（imagePath）。", "invalid_argument");
        }

        if (!_identities.TryCreate(payload.ImagePath, out var identity, out var identityError))
        {
            throw new AgentException("无法计算应用身份：" + identityError, "invalid_argument");
        }

        var actor = string.IsNullOrWhiteSpace(payload.OperatorName) ? SessionUserName() : payload.OperatorName!.Trim();
        var reason = string.IsNullOrWhiteSpace(payload.Reason) ? "管理员直接添加（跳过在线验证）" : payload.Reason.Trim();

        bool denied;

        lock (_stateSync)
        {
            denied = State.DeniedSha256.Contains(identity.Sha256, StringComparer.OrdinalIgnoreCase);
        }

        if (denied)
        {
            Audit(AuditCategory.AppApproval, "直接添加已授权应用", actor, Config.DeviceId, identity.ImagePath, "拒绝", "命中本地拒绝指纹");
            return new AddManagedAppReply
            {
                Verdict = AppVerdict.Deny,
                Message = "该应用指纹已被拒绝（命中本地拒绝缓存），不能直接添加。",
            };
        }

        if (!Config.DevMode && !identity.IsSigned)
        {
            var request = new ApprovalRequest
            {
                RequestId = Guid.NewGuid().ToString(),
                CreatedUtc = DateTimeOffset.UtcNow,
                UpdatedUtc = DateTimeOffset.UtcNow,
                Identity = identity,
                RequestedScope = payload.Scope,
                Reason = reason,
                State = ApprovalState.PendingReview,
                StatusText = "未签名应用不能由管理员直接放行，已转为待审批",
                Progress = 100,
                VerdictReason = "非开发模式下未签名应用必须经过审批",
                Operator = actor,
            };

            lock (_stateSync)
            {
                State.Approvals.Add(request);
                SaveStateLocked();
            }

            Audit(AuditCategory.AppApproval, "直接添加已授权应用", actor, Config.DeviceId, identity.ImagePath, "待审批", "未签名应用转为待审批");

            return new AddManagedAppReply
            {
                Verdict = AppVerdict.Review,
                Request = request,
                Message = "非开发模式下未签名应用不能直接生效，已转为待审批。",
            };
        }

        ManagedApp managedApp;
        PolicyView policy;

        lock (_stateSync)
        {
            managedApp = CreateManagedAppLocked(identity, payload.Scope, AppSource.Explicit, actor, reason);
            SaveStateLocked();
        }

        policy = RenderPolicy("直接添加已授权应用");

        Audit(
            AuditCategory.AppApproval,
            "直接添加已授权应用",
            actor,
            Config.DeviceId,
            identity.ImagePath,
            "允许",
            $"决策={managedApp.DecisionId}；范围={managedApp.Scope}；本地策略版本={policy.LocalVersion}；策略状态={policy.State}");

        return new AddManagedAppReply
        {
            Verdict = AppVerdict.Allow,
            App = managedApp,
            Message = "已添加为已授权应用。" + PolicySuffix(policy),
        };
    }

    /// <summary>移除一条已授权应用并重新渲染策略。</summary>
    public RemoveManagedAppReply RemoveManagedApp(PipeClientIdentity caller, RemoveManagedAppPayload payload)
    {
        RequireAdministrator(caller, "移除已授权应用");

        if (string.IsNullOrWhiteSpace(payload.DecisionId))
        {
            throw new AgentException("必须提供 decisionId。", "invalid_argument");
        }

        var actor = string.IsNullOrWhiteSpace(payload.OperatorName) ? SessionUserName() : payload.OperatorName!.Trim();
        ManagedApp? removed;

        lock (_stateSync)
        {
            removed = State.ManagedApps.FirstOrDefault(app =>
                string.Equals(app.DecisionId, payload.DecisionId, StringComparison.Ordinal));
            if (removed is not null)
            {
                State.ManagedApps.Remove(removed);
                SaveStateLocked();
            }
        }

        if (removed is null)
        {
            throw new AgentException($"找不到已授权应用：{payload.DecisionId}。", "not_found");
        }

        var policy = RenderPolicy("移除已授权应用");

        Audit(
            AuditCategory.AppApproval,
            "移除已授权应用",
            actor,
            Config.DeviceId,
            removed.Identity.ImagePath,
            "成功",
            $"决策={removed.DecisionId}；SHA-256={removed.Identity.Sha256}；本地策略版本={policy.LocalVersion}；策略状态={policy.State}");

        return new RemoveManagedAppReply
        {
            Removed = true,
            Message = "已移除该应用。" + PolicySuffix(policy),
        };
    }

    /// <summary>设置保护根目录（DOS 路径），校验后写配置并重新渲染 policy.txt。</summary>
    public SetBoxRootsReply SetBoxRoots(PipeClientIdentity caller, SetBoxRootsPayload payload)
    {
        RequireAdministrator(caller, "设置保护根目录");

        var normalized = new List<string>();

        foreach (var raw in payload.DosPaths)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var path = PolicyPath.NormalizeDosPath(raw);

            if (!PolicyPath.TryToDevicePath(path, out _, out var error))
            {
                throw new AgentException($"保护根目录路径无效：{raw}（{error}）", "invalid_argument");
            }

            if (!normalized.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                normalized.Add(path);
            }
        }

        var actor = string.IsNullOrWhiteSpace(payload.OperatorName) ? SessionUserName() : payload.OperatorName!.Trim();
        string[] missing;

        lock (_configSync)
        {
            Config.BoxRootDosPaths = normalized;
            _configStore.Save(Config);

            missing = normalized.Where(path => !Directory.Exists(path)).ToArray();
        }

        var policy = RenderPolicy("设置保护根目录");

        Audit(
            AuditCategory.Policy,
            "设置保护根目录",
            actor,
            Config.DeviceId,
            string.Join("; ", normalized),
            policy.State == PolicyApplyState.Error ? "失败" : "成功",
            $"根目录 {normalized.Count} 个；策略文件={PolicyFilePath}；本地策略版本={policy.LocalVersion}；" +
            $"策略状态={policy.State}；不存在的目录={missing.Length}；说明={policy.Message}");

        var message = normalized.Count == 0
            ? "已清空保护根目录（盒子关闭：加密文件将被拒绝访问）。"
            : $"已设置 {normalized.Count} 个保护根目录。";

        if (missing.Length > 0)
        {
            message += $" 注意：{missing.Length} 个目录当前不存在（{string.Join("; ", missing)}），创建后自动生效。";
        }

        if (policy.State == PolicyApplyState.Error)
        {
            throw new AgentException(policy.Message, "agent_error");
        }

        var sweepStatus = _probe.Probe(Config, PolicyFilePath, AgentMode, EffectivePipeName, caller.IsAdministrator);
        var boxSweep = EncClicent.Agent.Protection.BoxSweepStatus.Read(PolicyFilePath, sweepStatus, policy, _log);

        return new SetBoxRootsReply
        {
            Policy = policy,
            BoxSweep = boxSweep,
            Message = message + " " + policy.Message,
        };
    }

    internal bool IsInsideAnyBoxRoot(string path)
    {
        foreach (var root in Config.BoxRootDosPaths)
        {
            var normalizedRoot = PolicyPath.NormalizeDosPath(root).TrimEnd('\\');
            var normalizedPath = PolicyPath.NormalizeDosPath(path);

            if (normalizedPath.StartsWith(normalizedRoot + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>修改租户/服务端地址/离线 TTL 等偏好。</summary>
    public SetPreferencesReply SetPreferences(PipeClientIdentity caller, SetPreferencesPayload payload)
    {
        RequireAdministrator(caller, "修改客户端偏好");

        if (payload.OfflineTtlHours is < 1 or > 720)
        {
            throw new AgentException("离线可用 TTL 必须是 1-720 小时。", "invalid_argument");
        }

        var actor = string.IsNullOrWhiteSpace(payload.OperatorName) ? SessionUserName() : payload.OperatorName!.Trim();

        lock (_configSync)
        {
            if (!string.IsNullOrWhiteSpace(payload.TenantId))
            {
                Config.TenantId = payload.TenantId.Trim();
            }

            Config.ServerUrl = payload.ServerUrl?.Trim() ?? "";
            Config.ServerCertPin = payload.ServerCertPin?.Trim() ?? "";
            Config.ServerEnrollCode = payload.ServerEnrollCode?.Trim() ?? "";
            Config.ServerDeliveryEnabled = payload.ServerDeliveryEnabled;
            Config.OfflineTtlHours = payload.OfflineTtlHours;
            Config.ServerMode = string.IsNullOrWhiteSpace(Config.ServerUrl) ? ServerMode.Mock : ServerMode.Remote;
            _configStore.Save(Config);
        }

        string message;
        var policy = _policy.Current;

        if (Config.ServerMode == ServerMode.Remote)
        {
            lock (_stateSync)
            {
                if (State.ServerPolicy is not null)
                {
                    State.ServerPolicy = null;
                    SaveStateLocked();
                }
            }

            message = "已保存服务端连接。服务器页会显示真实服务端只读状态。";
        }
        else
        {
            var changed = false;

            lock (_stateSync)
            {
                changed = _mockServer.EnsureSnapshot(Config, State, _catalog.GetDefaultAllowIds(), force: true);

                if (changed)
                {
                    SaveStateLocked();
                }
            }

            message = changed
                ? $"已保存；本地模拟服务已重新签发策略快照（版本 {State.ServerPolicy?.PolicyVersion}）。"
                : "已保存。";
        }

        Audit(
            AuditCategory.Policy,
            "修改客户端偏好",
            actor,
            Config.DeviceId,
            Config.ServerUrl.Length > 0 ? Config.ServerUrl : "本地模拟服务",
            "成功",
            $"租户={Config.TenantId}；服务端模式={Config.ServerMode}；离线TTL={Config.OfflineTtlHours}h；策略状态={policy.State}");

        return new SetPreferencesReply
        {
            Config = CloneConfig(Config),
            Message = message,
        };
    }

    /// <summary>立即重新渲染并下发策略文件。</summary>
    public RefreshPolicyReply RefreshPolicy(PipeClientIdentity caller)
    {
        RequireAdministrator(caller, "刷新策略");

        var actor = SessionUserName();
        var policy = RenderPolicy("手动刷新");

        Audit(
            AuditCategory.Policy,
            "刷新策略",
            actor,
            Config.DeviceId,
            PolicyFilePath,
            policy.State == PolicyApplyState.Error ? "失败" : "成功",
            $"本地策略版本={policy.LocalVersion}；状态={policy.State}；说明={policy.Message}");

        if (policy.State == PolicyApplyState.Error)
        {
            throw new AgentException(policy.Message, "agent_error");
        }

        var sweepStatus = _probe.Probe(Config, PolicyFilePath, AgentMode, EffectivePipeName, caller.IsAdministrator);
        var boxSweep = EncClicent.Agent.Protection.BoxSweepStatus.Read(PolicyFilePath, sweepStatus, policy, _log);

        return new RefreshPolicyReply
        {
            Policy = policy,
            BoxSweep = boxSweep,
            Message = policy.Message,
        };
    }

    /// <summary>
    /// 激活保护：确保驱动已安装（缺则安装）并加载、启动 EncService（先渲染
    /// policy.txt），盒子解锁。客户端启动/登录成功后调用。
    ///
    /// Phase A 不要求管理员令牌：登录本身就是"这台单用户 VM 上的合法客户端"，
    /// 真正的权限边界在 Windows 层——装/加载驱动需要管理员或 SYSTEM，失败会
    /// 如实返回给 UI；调用者与结果全部写审计（Device + Auth）。
    /// </summary>
    public ProtectionActionReply ActivateProtection(PipeClientIdentity caller, ProtectionActionRequest request)
    {
        var actor = string.IsNullOrWhiteSpace(request.OperatorName) ? SessionUserName() : request.OperatorName!.Trim();

        Audit(
            AuditCategory.Auth,
            "激活保护请求",
            actor,
            Config.DeviceId,
            "保护生命周期",
            "请求",
            $"调用者={caller.Describe()}；ManageProtection={Config.ManageProtection}；LockBoxOnClientExit={Config.LockBoxOnClientExit}");

        RequireProtectionManagement("激活保护");

        var result = _protection.Activate(actor, caller.Describe());

        // DeviceProbe 有 1.2 秒缓存：动作后必须强制重查，否则 UI 会看到激活前的状态。
        _probe.Invalidate();
        var snapshot = BuildSnapshot(caller);

        return new ProtectionActionReply
        {
            Success = result.Success,
            Armed = snapshot.Status.ProtectionArmed,
            Message = result.Message,
            Status = snapshot.Status,
            Policy = snapshot.Policy,
        };
    }

    /// <summary>
    /// 停用保护：停止 EncService（盒子 fail closed 锁定），驱动保持加载。
    /// 客户端退出/注销时调用；幂等——EncService 本来就没在跑时返回成功并说明。
    /// </summary>
    public ProtectionActionReply DeactivateProtection(PipeClientIdentity caller, ProtectionActionRequest request)
    {
        var actor = string.IsNullOrWhiteSpace(request.OperatorName) ? SessionUserName() : request.OperatorName!.Trim();

        Audit(
            AuditCategory.Auth,
            "停用保护请求",
            actor,
            Config.DeviceId,
            "保护生命周期",
            "请求",
            $"调用者={caller.Describe()}；ManageProtection={Config.ManageProtection}；LockBoxOnClientExit={Config.LockBoxOnClientExit}");

        RequireProtectionManagement("停用保护");

        var result = _protection.Deactivate(actor, caller.Describe(), "客户端请求停用保护");

        _probe.Invalidate();
        var snapshot = BuildSnapshot(caller);

        return new ProtectionActionReply
        {
            Success = result.Success,
            Armed = snapshot.Status.ProtectionArmed,
            Message = result.Message,
            Status = snapshot.Status,
            Policy = snapshot.Policy,
        };
    }

    /// <summary>
    /// 测试模式：开始驱动 ETL 录制（wpr.exe + 包内 DrvEncVault.wprp）。
    ///
    /// 不要求调用者是管理员：UI 通常以普通用户运行，而 WPR 由以管理员/SYSTEM
    /// 运行的 Agent 执行。失败返回 Active=false，UI 必须阻止登录（测试模式没有
    /// ETL 就没有证据，不能静默降级）。
    /// </summary>
    public TestSessionReply BeginTestSession(PipeClientIdentity caller, TestSessionRequest request)
    {
        var actor = string.IsNullOrWhiteSpace(request?.OperatorName) ? SessionUserName() : request!.OperatorName!.Trim();
        var result = _testSession.Begin();

        Audit(
            AuditCategory.Device,
            "开始测试 ETL",
            actor,
            Config.DeviceId,
            result.SessionDirectory,
            result.Active ? "成功" : "失败",
            $"调用者={caller.Describe()}；{result.Message}");

        return new TestSessionReply
        {
            Active = result.Active,
            SessionDirectory = result.SessionDirectory,
            EtlPath = result.EtlPath,
            Message = result.Message,
        };
    }

    /// <summary>
    /// 测试模式：停止 ETL，并把 .etl + 全部日志收进包的 log\session-&lt;stamp&gt;\。
    /// 客户端关闭时调用；幂等（没有活动会话时返回 Active=false 的成功说明）。
    /// </summary>
    public TestSessionReply EndTestSession(PipeClientIdentity caller, TestSessionRequest request)
    {
        var actor = string.IsNullOrWhiteSpace(request?.OperatorName) ? SessionUserName() : request!.OperatorName!.Trim();
        var result = _testSession.End();

        Audit(
            AuditCategory.Device,
            "结束测试 ETL",
            actor,
            Config.DeviceId,
            result.SessionDirectory,
            string.IsNullOrWhiteSpace(result.EtlPath) ? "失败" : "成功",
            $"调用者={caller.Describe()}；{result.Message}");

        return new TestSessionReply
        {
            Active = result.Active,
            SessionDirectory = result.SessionDirectory,
            EtlPath = result.EtlPath,
            Message = result.Message,
        };
    }

    /// <summary>
    /// ManageProtection=false 时的统一拒绝：这不是"暂时失败"，而是配置明确不让
    /// Agent 碰驱动/服务；必须拒绝并说明由谁接管，不能悄悄回退成"假装成功"。
    /// </summary>
    private void RequireProtectionManagement(string action)
    {
        if (Config.ManageProtection)
        {
            return;
        }

        var detail =
            "config.ManageProtection=false：保护生命周期由外部脚本/服务管理，" +
            "Agent 不安装/加载驱动、也不启停 EncService。";

        Audit(AuditCategory.Device, action, SessionUserName(), Config.DeviceId, "保护生命周期", "拒绝", detail);
        _log.Warn($"{action}被拒绝：{detail}");

        throw new AgentException(
            $"本 Agent 未接管保护生命周期（{detail}）拒绝“{action}”。" +
            "请改用 tools\\dev-filter.ps1 或外部脚本完成激活/停用；Agent 不会假装成功。",
            "agent_error");
    }

    /// <summary>在状态锁内创建/复用 ManagedApp（同 SHA-256 已有有效条目时复用）。调用方负责保存状态。</summary>
    private ManagedApp CreateManagedAppLocked(
        AppIdentity identity,
        AccessScope scope,
        AppSource source,
        string operatorName,
        string reason)
    {
        var existing = State.ManagedApps.FirstOrDefault(app =>
            app.IsActive && string.Equals(app.Identity.Sha256, identity.Sha256, StringComparison.OrdinalIgnoreCase));

        if (existing is not null)
        {
            existing.Scope = scope;
            existing.Operator = operatorName;
            existing.Reason = reason;
            return existing;
        }

        var app = new ManagedApp
        {
            DecisionId = NewDecisionId(),
            Identity = identity,
            Verdict = AppVerdict.Allow,
            Scope = scope,
            Source = source,
            CreatedUtc = DateTimeOffset.UtcNow,
            ExpiresUtc = null,
            PolicyVersion = State.ServerPolicy?.PolicyVersion ?? Config.LocalPolicyVersion,
            Operator = operatorName,
            Reason = reason,
        };

        State.ManagedApps.Add(app);
        return app;
    }

    /// <summary>策略结果的一句话后缀，附在命令回复里让 UI 直接显示。</summary>
    private static string PolicySuffix(PolicyView policy) => policy.State switch
    {
        PolicyApplyState.Written => " 策略已写入，EncService 运行中，预计 1 秒内下发驱动。",
        PolicyApplyState.WrittenNoKeyService => " 策略已写入，EncService 未运行，服务启动时生效。",
        PolicyApplyState.Error => " 但策略写入失败：" + policy.Message,
        _ => " 策略状态：" + policy.State + "。",
    };

    private void RequireAdministrator(PipeClientIdentity caller, string action)
    {
        if (Config.DevMode)
        {
            _log.Info($"开发模式：跳过管理员校验执行“{action}”（{caller.Describe()}）");
            return;
        }

        if (!caller.IsAdministrator)
        {
            AuditDenial(action, caller, "调用者 Windows 令牌不是管理员");
            throw new AgentException($"“{action}”需要 Windows 管理员令牌（当前调用者不是管理员）。", "unauthorized");
        }

        var session = GetSession();

        if (session is null || session.Role != UserRole.Administrator)
        {
            AuditDenial(action, caller, session is null ? "未登录" : $"当前角色 {session.Role}");
            throw new AgentException($"“{action}”需要先以管理员角色登录（当前{(session is null ? "未登录" : "角色为 " + session.Role)}）。", "unauthorized");
        }
    }

    private void RequireApprover(PipeClientIdentity caller, string action)
    {
        if (Config.DevMode)
        {
            _log.Info($"开发模式：跳过审批角色校验执行“{action}”（{caller.Describe()}）");
            return;
        }

        if (!caller.IsAdministrator)
        {
            AuditDenial(action, caller, "调用者 Windows 令牌不是管理员");
            throw new AgentException($"“{action}”需要 Windows 管理员令牌（当前调用者不是管理员）。", "unauthorized");
        }

        var session = GetSession();

        if (session is null || !session.CanApprove)
        {
            AuditDenial(action, caller, session is null ? "未登录" : $"当前角色 {session.Role} 无审批权");
            throw new AgentException($"“{action}”需要审批员或管理员角色。", "unauthorized");
        }
    }

    private void AuditDenial(string action, PipeClientIdentity caller, string reason)
    {
        Audit(AuditCategory.Auth, "权限拒绝", caller.Describe(), Config.DeviceId, action, "拒绝", reason);
        _log.Warn($"权限拒绝：{action}；{reason}；调用者={caller.Describe()}");
    }

    /// <summary>
    /// B13 脱密申请：本地管理员审批，调用 EncService --approve-export 签发一次性
    /// token。Agent 只负责定位/启动 EncService 并转交结果，不接触明文或密钥。
    /// </summary>
    public CreateDecryptRequestReply CreateDecryptRequest(
        PipeClientIdentity caller,
        CreateDecryptRequestPayload payload)
    {
        var source = RequirePath(payload.SourcePath, "sourcePath");
        var destination = RequirePath(payload.DestinationPath, "destinationPath");
        ValidateExportPaths(source, destination);
        var reason = string.IsNullOrWhiteSpace(payload.Reason) ? "界面脱密申请" : payload.Reason.Trim();

        //
        // Server-managed mode: the request must go to the server and wait for
        // a Web administrator's approval. No local EncService token is issued
        // until that approval is observed by ExecuteDecryptExport.
        //
        if (!string.IsNullOrWhiteSpace(Config.ServerUrl))
        {
            var actor = SessionUserName();
            var submitted = _serverClient.SubmitDecryptRequest(
                Config, source, destination, actor, reason);

            if (!submitted.Success)
            {
                Audit(AuditCategory.Decrypt, "脱密申请", actor, Config.DeviceId, source, "失败", submitted.Message);
                throw new AgentException("提交服务端解密申请失败：" + submitted.Message, "server_error");
            }

            Audit(AuditCategory.Decrypt, "脱密申请", actor, Config.DeviceId, source, "待服务端审批",
                $"目标={destination}；请求={submitted.RequestId}；服务端状态={submitted.State}。");

            return new CreateDecryptRequestReply
            {
                SourcePath = source,
                DestinationPath = destination,
                ServerRequestId = submitted.RequestId,
                ServerState = submitted.State,
                RequiresServerApproval = true,
                Message = $"解密申请已提交服务端（{submitted.RequestId}），等待 Web 管理员批准。",
            };
        }

        RequireAdministrator(caller, "本地脱密审批");
        var service = LocateKeyService();
        var result = RunKeyService(service, new List<string>
        {
            "--approve-export", source, destination,
            "--reason", reason,
            "--confirm",
        });

        if (result.Code != 0 || !OutputHas(result.Output, "STATE: APPROVED"))
        {
            var detail = FirstError(result);
            Audit(AuditCategory.Decrypt, "脱密申请", SessionUserName(), Config.DeviceId, source, "拒绝", detail);
            throw new AgentException("脱密审批失败：" + detail, "agent_error");
        }

        var token = OutputField(result.Output, "TOKEN:");
        var expires = OutputField(result.Output, "EXPIRES:");
        long.TryParse(expires, out var expiresUnix);

        Audit(AuditCategory.Decrypt, "脱密申请", SessionUserName(), Config.DeviceId, source, "成功",
            $"目标={destination}；一次性 token 已签发；有效期至 {expires}。");

        return new CreateDecryptRequestReply
        {
            Token = token,
            ExpiresUnix = expiresUnix,
            SourcePath = source,
            DestinationPath = destination,
            Message = "已由本地管理员签发一次性 token；请在同一目标上执行导出。",
        };
    }

    /// <summary>B13 脱密导出：把一次性 token 交给 EncService 解包并写明文。</summary>
    public ExecuteDecryptExportReply ExecuteDecryptExport(
        PipeClientIdentity caller,
        ExecuteDecryptExportPayload payload)
    {
        var source = RequirePath(payload.SourcePath, "sourcePath");
        var destination = RequirePath(payload.DestinationPath, "destinationPath");
        ValidateExportPaths(source, destination);
        var token = (payload.Token ?? "").Trim();
        var serverRequestId = (payload.ServerRequestId ?? "").Trim();
        var reason = string.IsNullOrWhiteSpace(payload.Reason) ? "界面脱密导出" : payload.Reason.Trim();
        var service = LocateKeyService();
        string? serverPolicyFile = null;

        if (!string.IsNullOrWhiteSpace(serverRequestId))
        {
            if (string.IsNullOrWhiteSpace(Config.ServerUrl))
            {
                throw new AgentException("服务端未配置，不能使用服务端解密批准。", "invalid_argument");
            }

            var request = _serverClient.GetDecryptRequest(Config, serverRequestId);

            if (request is null)
            {
                throw new AgentException("找不到服务端解密申请：" + serverRequestId, "not_found");
            }

            if (!string.Equals(request.State, "approved", StringComparison.OrdinalIgnoreCase))
            {
                throw new AgentException(
                    $"服务端解密申请尚未批准（状态={request.State}），不能导出。",
                    "unauthorized");
            }

            //
            // The server approved this request; issue the local one-time token
            // only now. This keeps the UI/Agent gate server-controlled.
            //
            //
            // --decrypt-export also validates against a policy file; server
            // mode has no local policy roots, so pass the generated one.
            //
            serverPolicyFile = CreateServerPolicyFile();

            if (token.Length != 64)
            {
                var issued = IssueServerExportToken(serverRequestId, source, destination, reason);
                token = issued.Token;
            }
        }

        if (string.IsNullOrWhiteSpace(serverRequestId))
        {
            RequireAdministrator(caller, "本地脱密导出");
        }

        if (token.Length != 64)
        {
            throw new AgentException("一次性 token 格式不正确。", "invalid_argument");
        }

        var arguments = new List<string>
        {
            "--decrypt-export", source, destination,
            "--reason", reason,
            "--token", token,
            "--confirm",
        };

        if (!string.IsNullOrWhiteSpace(serverPolicyFile))
        {
            arguments.Insert(0, "--policy-file");
            arguments.Insert(1, serverPolicyFile);
        }

        if (Config.KeyServiceUseDevKey)
        {
            arguments.Insert(0, "--dev-key");
        }

        var result = RunKeyService(service, arguments);

        if (result.Code != 0 || !OutputHas(result.Output, "STATE: EXPORTED"))
        {
            var detail = FirstError(result);
            Audit(AuditCategory.Decrypt, "脱密导出", SessionUserName(), Config.DeviceId, source, "失败", detail);
            throw new AgentException("脱密导出失败：" + detail, "agent_error");
        }

        var sha = OutputField(result.Output, "SHA256:");
        Audit(AuditCategory.Decrypt, "脱密导出", SessionUserName(), Config.DeviceId, source, "成功",
            $"目标={destination}；明文 SHA-256={sha}；token 已被一次性消耗。" +
            (string.IsNullOrWhiteSpace(serverRequestId) ? "" : $"；服务端申请={serverRequestId}"));

        if (!string.IsNullOrWhiteSpace(serverRequestId))
        {
            _serverClient.CompleteDecryptRequest(Config, serverRequestId);
        }

        return new ExecuteDecryptExportReply
        {
            Exported = true,
            SourcePath = source,
            DestinationPath = destination,
            PlainSha256 = sha,
            Message = "脱密导出成功；一次性 token 已消耗。",
        };
    }

    /// <summary>查询服务端解密申请状态（UI 轮询用）。</summary>
    public GetServerDecryptRequestReply GetServerDecryptRequest(
        PipeClientIdentity caller,
        GetServerDecryptRequestPayload payload)
    {
        var requestId = (payload.RequestId ?? "").Trim();

        if (requestId.Length == 0)
        {
            throw new AgentException("requestId 不能为空。", "invalid_argument");
        }

        var request = _serverClient.GetDecryptRequest(Config, requestId);

        if (request is null)
        {
            throw new AgentException("服务端解密申请不存在或服务端不可达。", "not_found");
        }

        string token = "";
        long expiresUnix = 0;
        var message = $"服务端解密申请状态：{request.State}";

        if (string.Equals(request.State, "approved", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var issued = IssueServerExportToken(
                    request.RequestId,
                    request.SourcePath,
                    request.DestinationPath,
                    string.IsNullOrWhiteSpace(request.Reason) ? "服务端批准解密" : request.Reason);
                token = issued.Token;
                expiresUnix = issued.ExpiresUnix;
                message = "服务端已批准，本地一次性 token 已签发。";
            }
            catch (Exception exception)
            {
                message = "服务端已批准，但本地 token 签发失败：" + exception.Message;
            }
        }

        return new GetServerDecryptRequestReply
        {
            Request = request,
            Message = message,
            Token = token,
            ExpiresUnix = expiresUnix,
        };
    }

    /// <summary>
    /// 进程白名单申请（2026-11-15 需求）：Agent 计算镜像内容身份并登记为
    /// "待服务端审批"；服务端通道接通后由 Agent 上传，管理员审批后签名下发。
    /// 本地只落请求 JSON，不直接修改 policy.txt / trusted 列表（客户端不能自批）。
    /// </summary>
    public SubmitWhitelistRequestReply SubmitWhitelistRequest(
        PipeClientIdentity caller,
        SubmitWhitelistRequestPayload payload)
    {
        if (State.Session is null)
        {
            throw new AgentException("请先登录后再提交进程白名单申请。", "unauthorized");
        }

        var actor = string.IsNullOrWhiteSpace(payload.RequestedBy) ? SessionUserName() : payload.RequestedBy!.Trim();
        var imagePath = RequirePath(payload.ImagePath, "imagePath");

        if (!string.Equals(Path.GetExtension(imagePath), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new AgentException("白名单申请只接受 .exe 进程镜像。", "invalid_argument");
        }

        if (!_identities.TryCreate(imagePath, out var identity, out var error))
        {
            throw new AgentException("无法读取进程镜像身份：" + error, "invalid_argument");
        }

        var requestId = "";
        var state = "pending_server_review";
        var message = "";
        var reason = string.IsNullOrWhiteSpace(payload.Reason) ? "界面白名单申请" : payload.Reason.Trim();

        if (!string.IsNullOrWhiteSpace(Config.ServerUrl))
        {
            var uploaded = _serverClient.SubmitWhitelistRequest(
                Config,
                imagePath,
                identity.DisplayName,
                identity.Sha256,
                identity.SignerShort,
                actor,
                reason);

            if (!uploaded.Success)
            {
                throw new AgentException(
                    "白名单申请上传服务端失败：" + uploaded.Message,
                    "server_error");
            }

            requestId = uploaded.RequestId;
            state = uploaded.State;
            message = uploaded.AlreadyPending
                ? $"该进程已有一条待审批申请（{requestId}），未重复提交；请等待管理员审批。"
                : $"白名单申请已提交服务端（{requestId}），等待管理员审批；批准后才加入 trusted。";
        }
        else
        {
            requestId = "wl-" + DateTime.UtcNow.ToString("yyyyMMddHHmmssfff") + "-" + Guid.NewGuid().ToString("N")[..8];
            message = $"白名单申请已登记（{requestId}）；未配置服务端，只保存在本地。";
        }

        var directory = Path.Combine(Paths.DataDirectory, "whitelist-requests");
        Directory.CreateDirectory(directory);

        var record = new
        {
            requestId,
            state,
            imagePath,
            reason,
            requestedBy = actor,
            requestedUtc = DateTimeOffset.UtcNow,
            caller = caller.Describe(),
            identity,
        };

        var path = Path.Combine(directory, requestId + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(record, EncJson.Compact), new UTF8Encoding(false));

        Audit(
            AuditCategory.AppApproval,
            "白名单申请",
            actor,
            Config.DeviceId,
            imagePath,
            "待服务端审批",
            $"请求={requestId}；sha256={identity.Sha256}；签名者={identity.SignerShort}；上传服务端={ !string.IsNullOrWhiteSpace(Config.ServerUrl) }");

        return new SubmitWhitelistRequestReply
        {
            RequestId = requestId,
            State = state,
            Identity = identity,
            SubmittedUtc = DateTimeOffset.UtcNow,
            Message = message,
        };
    }

    /// <summary>
    /// 读取本机登记的白名单申请（2026-11-15 需求：每个申请独立显示进度）。
    /// 未接通服务端通道时，所有申请都停在“等待服务端审批”；接通后由服务端回写状态。
    /// </summary>
    public WhitelistRequestListReply GetWhitelistRequests(PipeClientIdentity caller)
    {
        var requests = new List<WhitelistRequestView>();
        var directory = Path.Combine(Paths.DataDirectory, "whitelist-requests");

        if (!Directory.Exists(directory))
        {
            if (!string.IsNullOrWhiteSpace(Config.ServerUrl))
        {
            var serverStates = _serverClient.GetWhitelistRequestStates(Config);

            foreach (var request in requests)
            {
                if (!serverStates.TryGetValue(request.RequestId, out var state))
                {
                    continue;
                }

                request.State = state switch
                {
                    "approved" => "approved",
                    "rejected" => "rejected",
                    _ => "pending_server_review",
                };

                (request.StateText, request.StageText, request.ProgressPercent) = state switch
                {
                    "approved" => ("已批准 · 已加入白名单", "第 4/4 步 · 服务端已加入 trusted", 100),
                    "rejected" => ("服务端已拒绝", "第 2/4 步 · 审批拒绝", 50),
                    _ => ("等待服务端审批", "第 1/4 步 · 等待服务端审批", 25),
                };
            }
        }

        return new WhitelistRequestListReply { Requests = requests };
        }

        foreach (var file in Directory.EnumerateFiles(directory, "*.json")
                     .OrderByDescending(File.GetLastWriteTimeUtc)
                     .Take(100))
        {
            try
            {
                using var document = JsonDocument.Parse(File.ReadAllText(file));
                var root = document.RootElement;

                var requestId = ReadString(root, "requestId");
                var imagePath = ReadString(root, "imagePath");
                var reason = ReadString(root, "reason");
                var sha = "";
                var productName = "";

                if (root.TryGetProperty("identity", out var identity) && identity.ValueKind == JsonValueKind.Object)
                {
                    sha = ReadString(identity, "sha256");
                    productName = ReadString(identity, "productName");
                }

                var submitted = root.TryGetProperty("requestedUtc", out var utcElement) &&
                                utcElement.TryGetDateTimeOffset(out var parsedUtc)
                    ? parsedUtc
                    : new DateTimeOffset(File.GetLastWriteTimeUtc(file), TimeSpan.Zero);

                var processName = Path.GetFileName(imagePath);
                var displayName = string.IsNullOrWhiteSpace(productName)
                    ? Path.GetFileNameWithoutExtension(imagePath)
                    : productName;

                requests.Add(new WhitelistRequestView
                {
                    RequestId = requestId,
                    ProcessName = processName,
                    DisplayName = displayName,
                    ImagePath = imagePath,
                    Sha256Short = sha.Length > 16 ? sha[..16] : sha,
                    Reason = reason,
                    SubmittedUtc = submitted,
                    State = "pending_server_review",
                    StateText = "等待服务端审批",
                    StageText = "第 1/4 步 · 等待服务端审批",
                    ProgressPercent = 25,
                });
            }
            catch (Exception exception) when (exception is IOException or JsonException or UnauthorizedAccessException)
            {
                _log.Warn($"读取白名单申请失败（跳过）：{file}（{exception.Message}）");
            }
        }

        if (!string.IsNullOrWhiteSpace(Config.ServerUrl))
        {
            var serverStates = _serverClient.GetWhitelistRequestStates(Config);

            foreach (var request in requests)
            {
                if (!serverStates.TryGetValue(request.RequestId, out var state))
                {
                    continue;
                }

                request.State = state switch
                {
                    "approved" => "approved",
                    "rejected" => "rejected",
                    _ => "pending_server_review",
                };

                (request.StateText, request.StageText, request.ProgressPercent) = state switch
                {
                    "approved" => ("已批准 · 已加入白名单", "第 4/4 步 · 服务端已加入 trusted", 100),
                    "rejected" => ("服务端已拒绝", "第 2/4 步 · 审批拒绝", 50),
                    _ => ("等待服务端审批", "第 1/4 步 · 等待服务端审批", 25),
                };
            }
        }

        return new WhitelistRequestListReply { Requests = requests };
    }

    private static string ReadString(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? ""
            : "";
    /// <summary>EDLP 魔数（'EDLP'）检测。</summary>
    private static bool IsEdlpFile(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, bufferSize: 4096);
            Span<byte> magic = stackalloc byte[4];

            return stream.Read(magic) == 4 &&
                   magic[0] == (byte)'E' && magic[1] == (byte)'D' &&
                   magic[2] == (byte)'L' && magic[3] == (byte)'P';
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>轮询等待驱动把目标文件加密成 EDLP（最多 timeout）。</summary>
    private static bool WaitForEdlp(string path, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            if (IsEdlpFile(path))
            {
                return true;
            }

            Thread.Sleep(100);
        }

        return IsEdlpFile(path);
    }

    /// <summary>读取 EDLP 头的 PlainSize（偏移 44，ULONG）；失败返回 null。</summary>
    private static long? ReadEdlpPlainSize(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, bufferSize: 4096);
            Span<byte> header = stackalloc byte[64];

            if (stream.Read(header) != header.Length)
            {
                return null;
            }

            return BitConverter.ToUInt32(header.Slice(44, 4));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>目标是否位于任一盒子根目录下（大小写不敏感、整目录前缀）。</summary>
    private static bool IsUnderBoxRoot(string path, IReadOnlyList<string> roots)
    {
        var normalized = PolicyPath.NormalizeDosPath(path);

        foreach (var root in roots)
        {
            if (normalized.Equals(root, StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string RequirePath(string? path, string name)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new AgentException($"必须提供 {name}。", "invalid_argument");
        }

        try
        {
            return Path.GetFullPath(path.Trim());
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new AgentException($"{name} 不是合法路径：{path}", "invalid_argument");
        }
    }

    /// <summary>
    /// 在消耗一次性 token 之前做本地可判断的检查：源存在、目标父目录存在、
    /// 目标尚未存在。这样“路径写错/忘了建目录”不会浪费一次审批 token。
    /// 源文件是否 EDLP/目标是否在箱外仍由 EncService 做最终判定。
    /// </summary>
    private static void ValidateExportPaths(string source, string destination)
    {
        if (!File.Exists(source))
        {
            throw new AgentException($"源文件不存在：{source}", "invalid_argument");
        }

        if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
        {
            throw new AgentException("源文件和目标文件不能是同一个路径。", "invalid_argument");
        }

        var parent = Path.GetDirectoryName(destination);
        if (string.IsNullOrWhiteSpace(parent) || !Directory.Exists(parent))
        {
            throw new AgentException($"目标父目录不存在：{parent ?? destination}", "invalid_argument");
        }

        if (File.Exists(destination))
        {
            throw new AgentException($"目标文件已存在，请换一个目标路径：{destination}", "invalid_argument");
        }
    }

    /// <summary>服务端已批准后签发本地一次性 token（同一申请复用缓存）。</summary>
    private (string Token, long ExpiresUnix) IssueServerExportToken(
        string requestId,
        string source,
        string destination,
        string reason)
    {
        lock (_serverDecryptTokenSync)
        {
            if (_serverDecryptTokens.TryGetValue(requestId, out var cached))
            {
                return cached;
            }
        }

        var policyFile = CreateServerPolicyFile();
        var service = LocateKeyService();
        var approve = RunKeyService(service, new List<string>
        {
            "--policy-file", policyFile,
            "--approve-export", source, destination,
            "--reason", reason,
            "--confirm",
        });

        if (approve.Code != 0 || !OutputHas(approve.Output, "STATE: APPROVED"))
        {
            throw new AgentException("本地脱密 token 签发失败：" + FirstError(approve), "agent_error");
        }

        var token = OutputField(approve.Output, "TOKEN:");
        long.TryParse(OutputField(approve.Output, "EXPIRES:"), out var expiresUnix);

        if (token.Length != 64)
        {
            throw new AgentException("本地脱密 token 签发返回了非法 token。", "agent_error");
        }

        lock (_serverDecryptTokenSync)
        {
            _serverDecryptTokens[requestId] = (token, expiresUnix);
        }

        return (token, expiresUnix);
    }

    /// <summary>
    /// 生成 EncService 一次性审批使用的 policy 文件：server 模式下本地
    /// policy.txt 不会再被推送（可能 0 roots），必须把服务端 policy roots
    /// 转成 NT 设备路径临时写出来，否则 --approve-export 会报
    /// "policy is absent or has no roots"。
    /// </summary>
    private string CreateServerPolicyFile()
    {
        var summary = GetServerSummaryCached();

        if (summary.RootPaths.Count == 0)
        {
            throw new AgentException("服务端 policy 没有 roots，无法执行本地脱密导出。", "server_error");
        }

        var lines = new List<string>();
        var errors = new List<string>();

        foreach (var root in summary.RootPaths)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            if (!PolicyPath.TryToDevicePath(root, out var devicePath, out var error))
            {
                errors.Add(root + "：" + error);
                continue;
            }

            lines.Add("root=" + devicePath);
        }

        if (lines.Count == 0)
        {
            throw new AgentException("服务端 policy roots 无法转换为 NT 路径：" + string.Join("；", errors), "server_error");
        }

        var path = Path.Combine(Paths.DataDirectory, "server-policy.txt");
        File.WriteAllLines(path, lines, new UTF8Encoding(true));
        return path;
    }

    private string LocateKeyService()
    {
        var agentDirectory = Path.GetDirectoryName(AgentPaths.ExecutablePath)
                             ?? AppContext.BaseDirectory;
        var service = ProtectionBinaryLocator.FindKeyService(Config.KeyServiceExePath, agentDirectory, out var error);

        if (service is null)
        {
            throw new AgentException(error, "not_found");
        }

        return service;
    }

    private static (int Code, string Output, string Error) RunKeyService(string exe, IEnumerable<string> arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo)
                            ?? throw new AgentException("无法启动 EncService.exe。", "agent_error");

        var outputTask = process.StandardOutput.ReadToEndAsync();
        var errorTask = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit(30000))
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new AgentException("EncService.exe 在 30 秒内没有完成。", "agent_error");
        }

        var output = outputTask.GetAwaiter().GetResult();
        var error = errorTask.GetAwaiter().GetResult();
        return (process.ExitCode, output, error);
    }

    private static bool OutputHas(string output, string marker)
        => output.Contains(marker, StringComparison.OrdinalIgnoreCase);

    private static string OutputField(string output, string prefix)
    {
        foreach (var line in output.Split('\n'))
        {
            var text = line.Trim();
            if (text.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return text[prefix.Length..].Trim();
            }
        }
        return "";
    }

    private static string FirstError((int Code, string Output, string Error) result)
    {
        var reason = OutputField(result.Output, "REASON:");
        if (!string.IsNullOrWhiteSpace(reason)) return reason;
        if (!string.IsNullOrWhiteSpace(result.Error)) return result.Error.Trim();
        return $"EncService.exe 退出码 {result.Code}";
    }
}
