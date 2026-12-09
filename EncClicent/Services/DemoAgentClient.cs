using EncClicent.Contracts;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;
using EncClicent.Demo;

namespace EncClicent.Services;

/// <summary>
/// 演示数据实现：Agent 未运行（或用户显式勾选“演示模式”）时提供完整可交互的
/// 客户端体验。它不是“假后端”——每一处都会在界面上被明确标注为演示数据；
/// 用户操作（新增应用、审批、改根目录、改配置）会在本对象内产生真实状态变化，
/// 并重新生成快照，因此界面流程与接真实 Agent 时完全一致。
/// </summary>
public sealed class DemoAgentClient : IAgentClient
{
    private readonly DemoStore _store = new();

    private readonly List<WhitelistRequestView> _whitelistRequests = new()
    {
        new()
        {
            RequestId = "wl-demo-001",
            ProcessName = "Notepad.exe",
            DisplayName = "记事本",
            ImagePath = @"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2405.13.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe",
            Sha256Short = "3f8c2a91d4b7e6f0",
            Reason = "默认应用自动加入",
            SubmittedUtc = DateTimeOffset.UtcNow.AddHours(-6),
            State = "active",
            StateText = "已生效",
            StageText = "第 4/4 步 · 驱动已生效",
            ProgressPercent = 100,
        },
        new()
        {
            RequestId = "wl-demo-002",
            ProcessName = "Code.exe",
            DisplayName = "Visual Studio Code",
            ImagePath = @"C:\Program Files\Microsoft VS Code\Code.exe",
            Sha256Short = "9a1d6f30c2e8b745",
            Reason = "客户申请：打开项目文档",
            SubmittedUtc = DateTimeOffset.UtcNow.AddHours(-2),
            State = "signature_delivered",
            StateText = "已签名下发",
            StageText = "第 3/4 步 · 等待驱动下次判定",
            ProgressPercent = 75,
        },
        new()
        {
            RequestId = "wl-demo-003",
            ProcessName = "7zFM.exe",
            DisplayName = "7-Zip 文件管理器",
            ImagePath = @"C:\Program Files\7-Zip\7zFM.exe",
            Sha256Short = "c41b8e27a90d3f62",
            Reason = "客户申请：压缩包处理",
            SubmittedUtc = DateTimeOffset.UtcNow.AddMinutes(-30),
            State = "pending_server_review",
            StateText = "等待服务端审批",
            StageText = "第 1/4 步 · 等待服务端审批",
            ProgressPercent = 25,
        },
    };

    /// <inheritdoc />
    public string DisplayName => "演示数据（Agent 未连接）";

    /// <inheritdoc />
    public bool IsDemo => true;

    /// <inheritdoc />
    public Task<PingReply> PingAsync(CancellationToken cancellationToken)
        => Task.FromResult(new PingReply
        {
            AgentVersion = ProductInfo.Version,
            AgentUtc = DateTimeOffset.UtcNow,
            ProtocolVersion = ProductInfo.PipeProtocolVersion,
            PipeName = ProductInfo.DefaultPipeName,
            AgentMode = "console",
            DevMode = true,
        });

    /// <inheritdoc />
    public Task<LoginSession> LoginAsync(LoginRequest request, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var session = new LoginSession
            {
                UserName = string.IsNullOrWhiteSpace(request.UserName) ? "张伟" : request.UserName.Trim(),
                TenantId = string.IsNullOrWhiteSpace(request.TenantId) ? "acme" : request.TenantId.Trim(),
                Role = request.Role,
                IsWindowsAdmin = request.Role == UserRole.Administrator,
                LoginUtc = DateTimeOffset.UtcNow,
                DevMode = true,
                Message = "本地登录成功（演示数据模式，未接入 OIDC 服务端）",
            };

            _store.Session = session;
            _store.Device.CallerIsAdmin = session.IsWindowsAdmin;
            _store.AddAudit(
                AuditCategory.Auth,
                "用户登录",
                session.UserName,
                _store.Device.DeviceName,
                "成功",
                $"角色={Infrastructure.DisplayText.Role(session.Role)}；租户={session.TenantId}；演示数据模式。");

            return Task.FromResult(session);
        }
    }

    /// <inheritdoc />
    public Task LogoutAsync(string? userName, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var name = string.IsNullOrWhiteSpace(userName) ? _store.Session?.UserName ?? "未知用户" : userName;
            _store.Session = null;
            _store.AddAudit(AuditCategory.Auth, "用户注销", name, _store.Device.DeviceName, "成功", "会话已结束。");
            return Task.CompletedTask;
        }
    }

    /// <inheritdoc />
    public Task<DashboardSnapshot> GetSnapshotAsync(CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            _store.Device.ProbedUtc = DateTimeOffset.UtcNow;
            return Task.FromResult(_store.BuildSnapshot());
        }
    }

    /// <inheritdoc />
    public Task<AuditQueryResult> QueryAuditAsync(AuditQuery query, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            return Task.FromResult(_store.QueryAudit(query));
        }
    }

    /// <inheritdoc />
    public Task<CreateApprovalReply> CreateApprovalAsync(CreateApprovalPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var approver = _store.Session?.UserName ?? "张伟";
            var request = new ApprovalRequest
            {
                RequestId = "req-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss"),
                CreatedUtc = DateTimeOffset.UtcNow,
                UpdatedUtc = DateTimeOffset.UtcNow,
                Identity = DemoStore.BuildIdentity(payload.ImagePath, payload.Scope),
                FilePath = payload.FilePath,
                RequestedScope = payload.Scope,
                Reason = payload.Reason,
                State = ApprovalState.PendingReview,
                StatusText = "演示数据：已提交，等待审批员处理",
                Progress = 100,
                ProcessId = "8421",
            };

            _store.Approvals.Insert(0, request);
            _store.AddAudit(
                AuditCategory.AppApproval,
                "应用准入申请",
                approver,
                request.Identity.DisplayName,
                "待审批",
                $"申请范围={Infrastructure.DisplayText.Scope(payload.Scope)}；原因={payload.Reason}；演示数据。");

            return Task.FromResult(new CreateApprovalReply
            {
                Request = request,
                Message = "演示数据：申请已创建，等待审批。",
            });
        }
    }

    /// <inheritdoc />
    public Task<DecideApprovalReply> DecideApprovalAsync(DecideApprovalPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var approver = string.IsNullOrWhiteSpace(payload.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : payload.OperatorName;

            var request = _store.Approvals.FirstOrDefault(a => a.RequestId == payload.RequestId);
            if (request is null)
            {
                return Task.FromResult(new DecideApprovalReply
                {
                    Message = "演示数据：申请不存在或已被处理。",
                });
            }

            if (!request.IsInProgress)
            {
                return Task.FromResult(new DecideApprovalReply
                {
                    Request = request,
                    Message = "演示数据：该申请已经是终态，无需再次处理。",
                });
            }

            request.UpdatedUtc = DateTimeOffset.UtcNow;
            request.Operator = approver;
            request.Progress = 100;
            request.VerdictReason = string.IsNullOrWhiteSpace(payload.Reason)
                ? payload.Approve ? "管理员审批通过。" : "管理员拒绝。"
                : payload.Reason;

            ManagedApp? app = null;

            if (payload.Approve)
            {
                request.State = ApprovalState.Allowed;
                request.StatusText = $"已允许（{Infrastructure.DisplayText.Scope(payload.Scope)}），演示数据";
                request.DecisionId = _store.NextDecisionId();

                app = new ManagedApp
                {
                    DecisionId = request.DecisionId,
                    Identity = request.Identity,
                    Verdict = AppVerdict.Allow,
                    Scope = payload.Scope,
                    Source = AppSource.Explicit,
                    CreatedUtc = DateTimeOffset.UtcNow,
                    ExpiresUtc = null,
                    PolicyVersion = _store.Policy.LocalVersion + 1,
                    Operator = approver,
                    Reason = request.VerdictReason,
                };

                _store.ManagedApps.Insert(0, app);

                _store.AddAudit(
                    AuditCategory.AppApproval,
                    "应用审批：允许",
                    approver,
                    request.Identity.DisplayName,
                    "允许",
                    $"决策 {app.DecisionId}；范围={Infrastructure.DisplayText.Scope(payload.Scope)}；演示数据。");
            }
            else
            {
                request.State = ApprovalState.Denied;
                request.StatusText = "已拒绝，演示数据";
                request.DecisionId = _store.NextDecisionId();

                app = new ManagedApp
                {
                    DecisionId = request.DecisionId,
                    Identity = request.Identity,
                    Verdict = AppVerdict.Deny,
                    Scope = payload.Scope,
                    Source = AppSource.Explicit,
                    CreatedUtc = DateTimeOffset.UtcNow,
                    ExpiresUtc = null,
                    PolicyVersion = _store.Policy.LocalVersion + 1,
                    Operator = approver,
                    Reason = request.VerdictReason,
                };

                _store.ManagedApps.Insert(0, app);

                _store.AddAudit(
                    AuditCategory.AppApproval,
                    "应用审批：拒绝",
                    approver,
                    request.Identity.DisplayName,
                    "拒绝",
                    $"理由：{request.VerdictReason}；演示数据。");
            }

            _store.RebuildPolicy(writeAudit: false);

            return Task.FromResult(new DecideApprovalReply
            {
                Request = request,
                App = app,
                Message = payload.Approve ? "演示数据：已允许该应用并重新下发策略。" : "演示数据：已拒绝该应用。",
            });
        }
    }

    /// <inheritdoc />
    public Task<CancelApprovalReply> CancelApprovalAsync(CancelApprovalPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var request = _store.Approvals.FirstOrDefault(a => a.RequestId == payload.RequestId);

            if (request is null)
            {
                return Task.FromResult(new CancelApprovalReply
                {
                    Message = "演示数据：申请不存在或已被处理。",
                });
            }

            if (!request.IsInProgress)
            {
                return Task.FromResult(new CancelApprovalReply
                {
                    Request = request,
                    Message = "演示数据：该申请已结束，不能撤销。",
                });
            }

            var operatorName = string.IsNullOrWhiteSpace(payload.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : payload.OperatorName;

            request.State = ApprovalState.Expired;
            request.Progress = 100;
            request.StatusText = "申请人已撤销";
            request.Operator = operatorName;
            request.VerdictReason = "申请人撤销";
            request.UpdatedUtc = DateTimeOffset.UtcNow;

            _store.AddAudit(
                AuditCategory.AppApproval,
                "撤销应用申请",
                operatorName,
                request.Identity.DisplayName,
                "撤销",
                $"申请={request.RequestId}；演示数据。");

            return Task.FromResult(new CancelApprovalReply
            {
                Request = request,
                Message = "演示数据：已撤销申请，审批流水线终止。",
            });
        }
    }

    /// <inheritdoc />
    public Task<AddManagedAppReply> AddManagedAppAsync(AddManagedAppPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var operatorName = string.IsNullOrWhiteSpace(payload.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : payload.OperatorName;

            var identity = DemoStore.BuildIdentity(payload.ImagePath, payload.Scope);

            if (_store.Session?.Role == UserRole.Administrator)
            {
                var app = new ManagedApp
                {
                    DecisionId = _store.NextDecisionId(),
                    Identity = identity,
                    Verdict = AppVerdict.Allow,
                    Scope = payload.Scope,
                    Source = AppSource.Explicit,
                    CreatedUtc = DateTimeOffset.UtcNow,
                    ExpiresUtc = null,
                    PolicyVersion = _store.Policy.LocalVersion + 1,
                    Operator = operatorName,
                    Reason = payload.Reason,
                };

                _store.ManagedApps.Insert(0, app);
                _store.AddAudit(
                    AuditCategory.AppApproval,
                    "管理员直接授权应用",
                    operatorName,
                    identity.DisplayName,
                    "允许",
                    $"路径={payload.ImagePath}；范围={Infrastructure.DisplayText.Scope(payload.Scope)}；演示数据。");

                _store.RebuildPolicy(writeAudit: false);

                return Task.FromResult(new AddManagedAppReply
                {
                    Verdict = AppVerdict.Allow,
                    App = app,
                    Message = "演示数据：管理员直接授权，已生效并重新下发策略。",
                });
            }

            var request = new ApprovalRequest
            {
                RequestId = "req-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss"),
                CreatedUtc = DateTimeOffset.UtcNow,
                UpdatedUtc = DateTimeOffset.UtcNow,
                Identity = identity,
                RequestedScope = payload.Scope,
                Reason = payload.Reason,
                State = ApprovalState.PendingReview,
                StatusText = "演示数据：当前角色无审批权限，已转交审批员",
                Progress = 100,
            };

            _store.Approvals.Insert(0, request);
            _store.AddAudit(
                AuditCategory.AppApproval,
                "应用准入申请",
                operatorName,
                identity.DisplayName,
                "待审批",
                $"当前角色无直接授权权限，已提交审批；演示数据。");

            return Task.FromResult(new AddManagedAppReply
            {
                Verdict = AppVerdict.Review,
                Request = request,
                Message = "演示数据：已提交审批（当前角色不是管理员）。",
            });
        }
    }

    /// <inheritdoc />
    public Task<RemoveManagedAppReply> RemoveManagedAppAsync(RemoveManagedAppPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var app = _store.ManagedApps.FirstOrDefault(a => a.DecisionId == payload.DecisionId);
            if (app is null)
            {
                return Task.FromResult(new RemoveManagedAppReply
                {
                    Removed = false,
                    Message = "演示数据：未找到该授权记录。",
                });
            }

            var operatorName = string.IsNullOrWhiteSpace(payload.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : payload.OperatorName;

            _store.ManagedApps.Remove(app);
            _store.AddAudit(
                AuditCategory.AppApproval,
                "撤销应用授权",
                operatorName,
                app.Identity.DisplayName,
                "成功",
                $"决策 {app.DecisionId} 已撤销；演示数据。");

            _store.RebuildPolicy(writeAudit: false);

            return Task.FromResult(new RemoveManagedAppReply
            {
                Removed = true,
                Message = "演示数据：授权已撤销，策略已重新下发。",
            });
        }
    }

    /// <inheritdoc />
    public Task<SetBoxRootsReply> SetBoxRootsAsync(SetBoxRootsPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var operatorName = string.IsNullOrWhiteSpace(payload.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : payload.OperatorName;

            var roots = payload.DosPaths
                .Select(EncClicent.Contracts.Util.PolicyPath.NormalizeDosPath)
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            _store.Config.BoxRootDosPaths = roots;
            _store.RebuildPolicy(writeAudit: false);

            _store.AddAudit(
                AuditCategory.Policy,
                "保护根目录变更",
                operatorName,
                roots.Count == 0 ? "（关闭盒子）" : string.Join("、", roots),
                "成功",
                roots.Count == 0
                    ? "盒子已关闭，加密文件将拒绝访问；演示数据。"
                    : $"策略 v{_store.Policy.LocalVersion} 已重新下发；演示数据。");

            _store.Device.ProbedUtc = DateTimeOffset.UtcNow;

            return Task.FromResult(new SetBoxRootsReply
            {
                Policy = _store.Policy,
                Message = roots.Count == 0
                    ? "演示数据：已关闭加密盒子。"
                    : $"演示数据：已应用 {roots.Count} 个根目录，策略 v{_store.Policy.LocalVersion}。",
            });
        }
    }

    /// <inheritdoc />
    /// <inheritdoc />
    public Task<SetPreferencesReply> SetPreferencesAsync(SetPreferencesPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var operatorName = string.IsNullOrWhiteSpace(payload.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : payload.OperatorName;

            _store.Config.TenantId = payload.TenantId.Trim();
            _store.Config.ServerUrl = payload.ServerUrl.Trim();
            _store.Config.OfflineTtlHours = payload.OfflineTtlHours;
            _store.Config.ServerMode = string.IsNullOrWhiteSpace(payload.ServerUrl)
                ? ServerMode.Mock
                : ServerMode.Remote;

            _store.Device.ServerMode = _store.Config.ServerMode;
            _store.Device.ServerEndpoint = _store.Config.ServerUrl;

            _store.AddAudit(
                AuditCategory.Policy,
                "客户端偏好变更",
                operatorName,
                $"租户={payload.TenantId}；离线 TTL={payload.OfflineTtlHours} 小时",
                "成功",
                string.IsNullOrWhiteSpace(payload.ServerUrl)
                    ? "服务端地址为空，继续使用本地模拟服务；演示数据。"
                    : $"服务端地址={payload.ServerUrl}（远程服务端尚未接入，本次仅保存配置）。");

            return Task.FromResult(new SetPreferencesReply
            {
                Config = _store.Config,
                Message = "演示数据：配置已保存。",
            });
        }
    }

    /// <inheritdoc />
    public Task<RefreshPolicyReply> RefreshPolicyAsync(CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            _store.RebuildPolicy(writeAudit: true);

            return Task.FromResult(new RefreshPolicyReply
            {
                Policy = _store.Policy,
                Message = $"演示数据：策略 v{_store.Policy.LocalVersion} 已重新渲染。",
            });
        }
    }

    /// <inheritdoc />
    public Task<ProtectionActionReply> ActivateProtectionAsync(ProtectionActionRequest request, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var operatorName = string.IsNullOrWhiteSpace(request.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : request.OperatorName;

            // 演示数据：模拟“驱动已加载 + 密钥服务已启动 + 策略已下发”的成功结果。
            _store.Device.ProtectionArmed = true;
            _store.Device.ProtectionManaged = true;
            _store.Device.ProtectionMessage = "盒子已解锁：驱动运行中，密钥服务运行中（演示数据）。";
            _store.Device.ProbedUtc = DateTimeOffset.UtcNow;

            _store.AddAudit(
                AuditCategory.Device,
                "盒子解锁",
                operatorName,
                "客户端保护生命周期",
                "成功",
                "演示数据：客户端登录后自动激活保护（加载驱动 + 启动密钥服务）。");

            return Task.FromResult(new ProtectionActionReply
            {
                Success = true,
                Armed = true,
                Message = "演示数据：盒子已解锁（驱动运行中、密钥服务运行中）。",
                Status = _store.Device,
                Policy = _store.Policy,
            });
        }
    }

    /// <inheritdoc />
    public Task<TestSessionReply> BeginTestSessionAsync(TestSessionRequest request, CancellationToken cancellationToken)
        => Task.FromResult(new TestSessionReply
        {
            Active = false,
            Message = "演示模式不启动驱动 ETL。",
        });

    /// <inheritdoc />
    public Task<TestSessionReply> EndTestSessionAsync(TestSessionRequest request, CancellationToken cancellationToken)
        => Task.FromResult(new TestSessionReply
        {
            Active = false,
            Message = "演示模式没有 ETL 会话。",
        });

    /// <inheritdoc />
    public Task<ProtectionActionReply> DeactivateProtectionAsync(ProtectionActionRequest request, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var operatorName = string.IsNullOrWhiteSpace(request.OperatorName)
                ? _store.Session?.UserName ?? "张伟"
                : request.OperatorName;

            // 演示数据：锁定盒子 = 停止密钥服务；驱动保持加载（仍拒绝盒内明文写入）。
            _store.Device.ProtectionArmed = false;
            _store.Device.KeyServiceRunning = false;
            _store.Device.KeyServiceProcessId = 0;
            _store.Device.ProtectionMessage = "盒子已锁定：密钥服务已停止，盒内加密文件不可访问（驱动保留加载以阻止明文写入）。";
            _store.Device.ProbedUtc = DateTimeOffset.UtcNow;

            _store.AddAudit(
                AuditCategory.Device,
                "盒子锁定",
                operatorName,
                "客户端保护生命周期",
                "成功",
                "演示数据：客户端退出/注销后停止密钥服务，驱动保留加载；盒内加密文件 fail closed。");

            return Task.FromResult(new ProtectionActionReply
            {
                Success = true,
                Armed = false,
                Message = "演示数据：盒子已锁定（密钥服务已停止，驱动保留加载）。",
                Status = _store.Device,
                Policy = _store.Policy,
            });
        }
    }

    /// <inheritdoc />
    public Task<CreateDecryptRequestReply> CreateDecryptRequestAsync(CreateDecryptRequestPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var expires = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds();

            _store.AddAudit(
                AuditCategory.Decrypt,
                "脱密申请",
                _store.Session?.UserName ?? "张伟",
                payload.SourcePath,
                "成功",
                $"演示数据：一次性 token 已签发；目标={payload.DestinationPath}；理由={payload.Reason}。");

            return Task.FromResult(new CreateDecryptRequestReply
            {
                Token = token,
                ExpiresUnix = expires,
                SourcePath = payload.SourcePath,
                DestinationPath = payload.DestinationPath,
                Message = "演示数据：一次性 token 已签发（不会真正解包文件）。",
            });
        }
    }

    /// <inheritdoc />
    /// <inheritdoc />
    public Task<GetServerDecryptRequestReply> GetServerDecryptRequestAsync(GetServerDecryptRequestPayload payload, CancellationToken cancellationToken)
        => Task.FromResult(new GetServerDecryptRequestReply
        {
            Request = new ServerDecryptRequestView
            {
                RequestId = payload.RequestId,
                State = "approved",
            },
            Message = "演示数据：服务端已批准",
        });
    public Task<ExecuteDecryptExportReply> ExecuteDecryptExportAsync(ExecuteDecryptExportPayload payload, CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            _store.AddAudit(
                AuditCategory.Decrypt,
                "脱密导出",
                _store.Session?.UserName ?? "张伟",
                payload.SourcePath,
                "成功",
                $"演示数据：不会写入真实明文；目标={payload.DestinationPath}。");

            return Task.FromResult(new ExecuteDecryptExportReply
            {
                Exported = true,
                SourcePath = payload.SourcePath,
                DestinationPath = payload.DestinationPath,
                PlainSha256 = "demo-" + Guid.NewGuid().ToString("N"),
                Message = "演示数据：脱密导出已模拟完成（未接触真实文件）。",
            });
        }
    }

    /// <inheritdoc />
    public Task<SubmitWhitelistRequestReply> SubmitWhitelistRequestAsync(SubmitWhitelistRequestPayload payload, CancellationToken cancellationToken)
    {
        var imagePath = (payload.ImagePath ?? "").Trim();
        var requestId = "wl-demo-" + DateTime.UtcNow.ToString("yyyyMMddHHmmssfff");

        lock (_store.Gate)
        {
            _store.AddAudit(
                AuditCategory.AppApproval,
                "白名单申请",
                _store.Session?.UserName ?? "演示用户",
                imagePath,
                "待服务端审批",
                "演示数据模式：请求仅本地登记，未上传服务端。");
        }

        var identity = new AppIdentity
        {
            ImagePath = imagePath,
            Sha256 = new string('a', 64),
            SignerThumbprint = new string('b', 40),
            SignerSubject = "CN=Demo Signer, O=EncVault",
            ProductName = string.IsNullOrWhiteSpace(imagePath)
                ? "演示进程"
                : System.IO.Path.GetFileNameWithoutExtension(imagePath),
            ProductVersion = "1.0.0.0",
            Publisher = "EncVault Demo",
            FileSize = 1024 * 1024,
        };

        _whitelistRequests.Insert(0, new WhitelistRequestView
        {
            RequestId = requestId,
            ProcessName = System.IO.Path.GetFileName(imagePath),
            DisplayName = string.IsNullOrWhiteSpace(imagePath)
                ? "演示进程"
                : System.IO.Path.GetFileNameWithoutExtension(imagePath),
            ImagePath = imagePath,
            Sha256Short = new string('a', 16),
            Reason = string.IsNullOrWhiteSpace(payload.Reason) ? "界面白名单申请" : payload.Reason.Trim(),
            SubmittedUtc = DateTimeOffset.UtcNow,
            State = "pending_server_review",
            StateText = "等待服务端审批",
            StageText = "第 1/4 步 · 等待服务端审批",
            ProgressPercent = 25,
        });
        return Task.FromResult(new SubmitWhitelistRequestReply
        {
            RequestId = requestId,
            State = "pending_server_review",
            Identity = identity,
            SubmittedUtc = DateTimeOffset.UtcNow,
            Message = "已提交白名单申请（演示数据模式：未上传服务端）。",
        });
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<WhitelistRequestView>> GetWhitelistRequestsAsync(CancellationToken cancellationToken)
    {
        lock (_store.Gate)
        {
            return Task.FromResult<IReadOnlyList<WhitelistRequestView>>(_whitelistRequests.ToList());
        }
    }
    /// <inheritdoc />
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
