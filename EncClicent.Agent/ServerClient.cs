using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using EncClicent.Contracts.Ipc;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>
/// 真实服务端（EncVault.Server）的只读客户端。当前读取 loopback 测试管理接口
/// <c>/v1/admin/state</c> 与 <c>/v1/client/audit</c>；生产形态应换成签名清单/OIDC
/// 的用户接口，但这些数据形状保持不变，UI 不需要跟着改。
///
/// 服务端是 HTTPS：配置了 <see cref="AgentConfig.ServerCertPin"/> 时用证书 DER
/// SHA-256 精确 pin（测试自签名），否则走系统证书链校验。
/// </summary>
internal sealed class ServerDecryptSubmitResult
{
    public bool Success { get; init; }
    public string RequestId { get; init; } = "";
    public string State { get; init; } = "";
    public string Message { get; init; } = "";
}

internal sealed class ServerWhitelistSubmitResult
{
    public bool Success { get; init; }
    public string RequestId { get; init; } = "";
    public string State { get; init; } = "";
    public string Message { get; init; } = "";
    public bool AlreadyPending { get; init; }
}

internal sealed class ServerKeyDownloadResult
{
    public bool Success { get; init; }
    public string Path { get; init; } = "";
    public string Message { get; init; } = "";
}

internal sealed class ServerClient
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(3);

    public ServerView GetSummary(AgentConfig config)
    {
        var url = (config.ServerUrl ?? "").Trim();
        var view = new ServerView { Url = url };

        if (string.IsNullOrWhiteSpace(url))
        {
            view.State = "unconfigured";
            view.Message = "未配置服务端地址（设置 → 服务端地址）。";
            view.CheckedUtc = DateTimeOffset.UtcNow;
            return view;
        }

        try
        {
            using var handler = CreateHandler(config, out var pinError);

            if (handler is null)
            {
                view.State = "error";
                view.Message = pinError;
                view.CheckedUtc = DateTimeOffset.UtcNow;
                return view;
            }

            using var client = new HttpClient(handler) { Timeout = RequestTimeout };
            var baseUrl = url.TrimEnd('/');
            var json = client.GetStringAsync(baseUrl + "/v1/admin/state").GetAwaiter().GetResult();

            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;

            view.State = "online";
            view.Message = "已连接真实服务端（只读状态）。";

            if (root.TryGetProperty("policy", out var policy))
            {
                if (policy.TryGetProperty("version", out var version) && version.TryGetInt32(out var v))
                {
                    view.PolicyVersion = v;
                }

                view.RootCount = CountArray(policy, "roots");
                view.TrustedCount = CountArray(policy, "trusted");

                if (policy.TryGetProperty("roots", out var rootPaths) &&
                    rootPaths.ValueKind == JsonValueKind.Array)
                {
                    foreach (var rootPath in rootPaths.EnumerateArray())
                    {
                        if (view.RootPaths.Count >= 32)
                        {
                            break;
                        }

                        if (rootPath.ValueKind == JsonValueKind.String)
                        {
                            view.RootPaths.Add(rootPath.GetString() ?? "");
                        }
                    }
                }

                if (policy.TryGetProperty("trusted", out var trustedPaths) &&
                    trustedPaths.ValueKind == JsonValueKind.Array)
                {
                    foreach (var trusted in trustedPaths.EnumerateArray())
                    {
                        if (view.TrustedPaths.Count >= 200)
                        {
                            break;
                        }

                        if (trusted.ValueKind == JsonValueKind.String)
                        {
                            view.TrustedPaths.Add(trusted.GetString() ?? "");
                        }
                    }
                }
            }

            view.DeviceCount = CountArray(root, "devices");
            view.PendingDeletions = CountArray(root, "deletions");

            if (root.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.Array)
            {
                foreach (var file in files.EnumerateArray())
                {
                    if (view.Files.Count >= 100)
                    {
                        break;
                    }

                    var state = StringOf(file, "state");

                    if (string.Equals(state, "deleted", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var item = new ServerFileView
                    {
                        ServerFileId = StringOf(file, "serverFileId"),
                        TargetPath = StringOf(file, "targetPath"),
                        Mask = IntOf(file, "mask"),
                        State = state,
                        PlainSize = LongOf(file, "plainSize"),
                        PhysicalSize = LongOf(file, "physicalSize"),
                    };

                    view.FileCount++;

                    if (string.Equals(item.State, "delivered", StringComparison.OrdinalIgnoreCase))
                    {
                        view.DeliveredCount++;
                    }

                    view.Files.Add(item);
                }
            }

            try
            {
                var auditJson = client.GetStringAsync(
                    baseUrl + "/v1/client/audit?take=30").GetAwaiter().GetResult();

                using var auditDocument = JsonDocument.Parse(auditJson);

                if (auditDocument.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in auditDocument.RootElement.EnumerateArray())
                    {
                        if (view.RecentAudit.Count >= 50)
                        {
                            break;
                        }

                        view.RecentAudit.Add(new ServerAuditView
                        {
                            Type = StringOf(item, "type"),
                            Time = StringOf(item, "time"),
                            ReceivedUtc = StringOf(item, "receivedUtc"),
                            Status = IntOf(item, "status"),
                            ServerFileId = StringOf(item, "serverFileId"),
                            TargetPath = StringOf(item, "targetPath"),
                            Path = StringOf(item, "path"),
                        });
                    }
                }
            }
            catch (Exception auditException)
            {
                view.Message = view.Message + "（审计接口：" + auditException.Message + "）";
            }

            view.CheckedUtc = DateTimeOffset.UtcNow;
            return view;
        }
        catch (Exception exception)
        {
            view.State = "error";
            view.Message = "连接服务端失败：" + exception.Message;
            view.CheckedUtc = DateTimeOffset.UtcNow;
            return view;
        }
    }

    /// <summary>提交一条服务端解密申请（等待 Web 管理员批准）。</summary>
    public ServerDecryptSubmitResult SubmitDecryptRequest(
        AgentConfig config,
        string sourcePath,
        string destinationPath,
        string requestedBy,
        string reason)
    {
        var url = (config.ServerUrl ?? "").Trim();

        if (string.IsNullOrWhiteSpace(url))
        {
            return new ServerDecryptSubmitResult { Success = false, Message = "未配置服务端地址。" };
        }

        try
        {
            using var handler = CreateHandler(config, out var pinError);

            if (handler is null)
            {
                return new ServerDecryptSubmitResult { Success = false, Message = pinError };
            }

            var json = JsonSerializer.Serialize(new
            {
                sourcePath,
                destinationPath,
                requestedBy,
                reason,
            });

            using var client = new HttpClient(handler) { Timeout = RequestTimeout };
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = client.PostAsync(
                url.TrimEnd('/') + "/v1/decrypt/requests", content).GetAwaiter().GetResult();
            string body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();

            if (!response.IsSuccessStatusCode)
            {
                return new ServerDecryptSubmitResult
                {
                    Success = false,
                    Message = "服务端拒绝了解密申请：" + body,
                };
            }

            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            var requestId = StringOf(root, "requestId");
            var state = StringOf(root, "state");
            var message = StringOf(root, "message");

            return new ServerDecryptSubmitResult
            {
                Success = !string.IsNullOrWhiteSpace(requestId),
                RequestId = requestId,
                State = state,
                Message = string.IsNullOrWhiteSpace(message) ? "已提交服务端审批。" : message,
            };
        }
        catch (Exception exception)
        {
            return new ServerDecryptSubmitResult
            {
                Success = false,
                Message = "提交解密申请失败：" + exception.Message,
            };
        }
    }

    /// <summary>读取一条服务端解密申请的最新状态。</summary>
    public ServerDecryptRequestView? GetDecryptRequest(AgentConfig config, string requestId)
    {
        var url = (config.ServerUrl ?? "").Trim();

        if (string.IsNullOrWhiteSpace(url) || string.IsNullOrWhiteSpace(requestId))
        {
            return null;
        }

        try
        {
            using var handler = CreateHandler(config, out _);

            if (handler is null)
            {
                return null;
            }

            using var client = new HttpClient(handler) { Timeout = RequestTimeout };
            var json = client.GetStringAsync(
                url.TrimEnd('/') + "/v1/decrypt/requests").GetAwaiter().GetResult();

            using var document = JsonDocument.Parse(json);

            if (document.RootElement.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            foreach (var item in document.RootElement.EnumerateArray())
            {
                if (!string.Equals(StringOf(item, "requestId"), requestId, StringComparison.Ordinal))
                {
                    continue;
                }

                return new ServerDecryptRequestView
                {
                    RequestId = StringOf(item, "requestId"),
                    SourcePath = StringOf(item, "sourcePath"),
                    DestinationPath = StringOf(item, "destinationPath"),
                    RequestedBy = StringOf(item, "requestedBy"),
                    Reason = StringOf(item, "reason"),
                    State = StringOf(item, "state"),
                    CreatedUtc = StringOf(item, "createdUtc"),
                    DecidedUtc = StringOf(item, "decidedUtc"),
                };
            }
        }
        catch
        {
            return null;
        }

        return null;
    }

    /// <summary>导出成功后把服务端申请标记为 used。</summary>
    public void CompleteDecryptRequest(AgentConfig config, string requestId)
    {
        var url = (config.ServerUrl ?? "").Trim();

        if (string.IsNullOrWhiteSpace(url) || string.IsNullOrWhiteSpace(requestId))
        {
            return;
        }

        try
        {
            using var handler = CreateHandler(config, out _);

            if (handler is null)
            {
                return;
            }

            using var client = new HttpClient(handler) { Timeout = RequestTimeout };
            using var content = new StringContent("{}", Encoding.UTF8, "application/json");
            client.PostAsync(
                url.TrimEnd('/') + "/v1/decrypt/requests/" + Uri.EscapeDataString(requestId) + "/complete",
                content).GetAwaiter().GetResult();
        }
        catch
        {
        }
    }

    /// <summary>
    /// 把白名单申请上传到真实服务端，等待服务端审批后才加入 trusted。
    /// </summary>
    public ServerWhitelistSubmitResult SubmitWhitelistRequest(
        AgentConfig config,
        string imagePath,
        string appName,
        string sha256,
        string signer,
        string requestedBy,
        string reason)
    {
        var url = (config.ServerUrl ?? "").Trim();

        if (string.IsNullOrWhiteSpace(url))
        {
            return new ServerWhitelistSubmitResult { Success = false, Message = "未配置服务端地址。" };
        }

        try
        {
            using var handler = CreateHandler(config, out var pinError);

            if (handler is null)
            {
                return new ServerWhitelistSubmitResult { Success = false, Message = pinError };
            }

            var json = JsonSerializer.Serialize(new
            {
                imagePath,
                appName,
                sha256,
                signer,
                requestedBy,
                reason,
            });

            using var client = new HttpClient(handler) { Timeout = RequestTimeout };
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = client.PostAsync(
                url.TrimEnd('/') + "/v1/whitelist/requests", content).GetAwaiter().GetResult();

            string body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();

            if (!response.IsSuccessStatusCode)
            {
                return new ServerWhitelistSubmitResult
                {
                    Success = false,
                    Message = "服务端拒绝了白名单申请：" + body,
                };
            }

            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            var requestId = StringOf(root, "requestId");
            var state = StringOf(root, "state");
            var message = StringOf(root, "message");

            return new ServerWhitelistSubmitResult
            {
                Success = !string.IsNullOrWhiteSpace(requestId),
                RequestId = requestId,
                State = state,
                Message = string.IsNullOrWhiteSpace(message) ? "已提交服务端审批。" : message,
                AlreadyPending = message.Contains("already pending", StringComparison.OrdinalIgnoreCase),
            };
        }
        catch (Exception exception)
        {
            return new ServerWhitelistSubmitResult
            {
                Success = false,
                Message = "上传白名单申请失败：" + exception.Message,
            };
        }
    }

    /// <summary>
    /// 读取服务端白名单申请状态（pending/approved/rejected），按 requestId 返回。
    /// </summary>
    public Dictionary<string, string> GetWhitelistRequestStates(AgentConfig config)
    {
        var states = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var url = (config.ServerUrl ?? "").Trim();

        if (string.IsNullOrWhiteSpace(url))
        {
            return states;
        }

        try
        {
            using var handler = CreateHandler(config, out var pinError);

            if (handler is null)
            {
                return states;
            }

            using var client = new HttpClient(handler) { Timeout = RequestTimeout };
            var json = client.GetStringAsync(
                url.TrimEnd('/') + "/v1/whitelist/requests").GetAwaiter().GetResult();

            using var document = JsonDocument.Parse(json);

            if (document.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in document.RootElement.EnumerateArray())
                {
                    var requestId = StringOf(item, "requestId");
                    var state = StringOf(item, "state");

                    if (!string.IsNullOrWhiteSpace(requestId))
                    {
                        states[requestId] = state;
                    }
                }
            }
        }
        catch
        {
            // Status refresh is best-effort; the local request remains pending.
        }

        return states;
    }

    /// <summary>
    /// 通过 pinned TLS 下载服务端签名公钥（XML）到本地文件。测试环境用；
    /// 生产应改为预置/轮换的公钥分发，不依赖运行时下载。
    /// </summary>
    public ServerKeyDownloadResult DownloadSigningKey(AgentConfig config, string destinationPath)
    {
        var url = (config.ServerUrl ?? "").Trim();

        if (string.IsNullOrWhiteSpace(url))
        {
            return new ServerKeyDownloadResult { Success = false, Message = "未配置服务端地址。" };
        }

        try
        {
            using var handler = CreateHandler(config, out var pinError);

            if (handler is null)
            {
                return new ServerKeyDownloadResult { Success = false, Message = pinError };
            }

            using var client = new HttpClient(handler) { Timeout = RequestTimeout };
            var xml = client.GetStringAsync(url.TrimEnd('/') + "/v1/server-key").GetAwaiter().GetResult();

            if (string.IsNullOrWhiteSpace(xml) || !xml.Contains("<RSAKeyValue", StringComparison.Ordinal))
            {
                return new ServerKeyDownloadResult
                {
                    Success = false,
                    Message = "服务端返回的签名公钥不是 RSA XML。",
                };
            }

            var directory = Path.GetDirectoryName(destinationPath);

            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var temporary = destinationPath + ".tmp";
            File.WriteAllText(temporary, xml, new UTF8Encoding(false));
            File.Move(temporary, destinationPath, overwrite: true);

            return new ServerKeyDownloadResult
            {
                Success = true,
                Path = destinationPath,
                Message = "已下载服务端签名公钥。",
            };
        }
        catch (Exception exception)
        {
            return new ServerKeyDownloadResult
            {
                Success = false,
                Message = "下载服务端签名公钥失败：" + exception.Message,
            };
        }
    }

    private static HttpClientHandler? CreateHandler(AgentConfig config, out string error)
    {
        error = "";
        var handler = new HttpClientHandler();

        if (string.IsNullOrWhiteSpace(config.ServerCertPin))
        {
            return handler;
        }

        var pin = NormalizePin(config.ServerCertPin);

        if (pin.Length != 64)
        {
            error = "服务端证书 pin 必须是 64 位十六进制 SHA-256。";
            handler.Dispose();
            return null;
        }

        handler.ServerCertificateCustomValidationCallback =
            (request, certificate, chain, errors) =>
            {
                if (certificate is null)
                {
                    return false;
                }

                var actual = Convert.ToHexString(
                    SHA256.HashData(certificate.RawData)).ToLowerInvariant();
                return string.Equals(actual, pin, StringComparison.Ordinal);
            };

        return handler;
    }

    private static string NormalizePin(string pin)
    {
        var builder = new System.Text.StringBuilder(64);

        foreach (var c in pin)
        {
            if (Uri.IsHexDigit(c))
            {
                builder.Append(char.ToLowerInvariant(c));
            }
        }

        return builder.ToString();
    }

    private static int CountArray(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.GetArrayLength()
            : 0;
    }

    private static string StringOf(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? ""
            : "";
    }

    private static int IntOf(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.TryGetInt32(out var number)
            ? number
            : 0;
    }

    private static long LongOf(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.TryGetInt64(out var number)
            ? number
            : 0;
    }
}
