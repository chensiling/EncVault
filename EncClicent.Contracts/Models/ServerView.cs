using System.Text.Json.Serialization;

namespace EncClicent.Contracts.Models;

/// <summary>服务器下发文件的只读视图（UI/Agent 服务器状态页用）。</summary>
public sealed class ServerFileView
{
    public string ServerFileId { get; set; } = "";
    public string TargetPath { get; set; } = "";
    public int Mask { get; set; }
    public string State { get; set; } = "";
    public long PlainSize { get; set; }
    public long PhysicalSize { get; set; }
}

/// <summary>服务端审计事件（驱动/下发/权限/删除，Agent 只读展示）。</summary>
public sealed class ServerAuditView
{
    public string Type { get; set; } = "";
    public string Time { get; set; } = "";
    public string ReceivedUtc { get; set; } = "";
    public int Status { get; set; }
    public string ServerFileId { get; set; } = "";
    public string TargetPath { get; set; } = "";
    public string Path { get; set; } = "";
}

/// <summary>
/// 真实服务端（EncVault.Server）的只读摘要。Agent 通过 HTTPS 读取，
/// UI 只读展示；写操作由服务端管理台完成。
/// </summary>
public sealed class ServerView
{
    /// <summary>服务端地址；空表示未配置。</summary>
    public string Url { get; set; } = "";

    /// <summary>unconfigured / online / error。</summary>
    public string State { get; set; } = "unconfigured";

    /// <summary>状态说明或错误原因。</summary>
    public string Message { get; set; } = "";

    public int PolicyVersion { get; set; }
    public int RootCount { get; set; }
    public int TrustedCount { get; set; }

    /// <summary>服务端 policy 的 trusted 原始路径（DOS 路径，展示用）。</summary>
    public List<string> TrustedPaths { get; set; } = new();

    /// <summary>服务端 policy 的 roots（DOS/NT 路径，用于本地脱密策略）。</summary>
    public List<string> RootPaths { get; set; } = new();
    public int DeviceCount { get; set; }
    public int FileCount { get; set; }
    public int DeliveredCount { get; set; }
    public int PendingDeletions { get; set; }

    /// <summary>服务端文件列表（最多 100 条）。</summary>
    public List<ServerFileView> Files { get; set; } = new();

    /// <summary>服务端最近审计事件（最多 50 条，最新在前）。</summary>
    public List<ServerAuditView> RecentAudit { get; set; } = new();

    public DateTimeOffset? CheckedUtc { get; set; }

    [JsonIgnore]
    public bool IsOnline => string.Equals(State, "online", StringComparison.OrdinalIgnoreCase);

    [JsonIgnore]
    public bool IsConfigured => !string.IsNullOrWhiteSpace(Url);
}