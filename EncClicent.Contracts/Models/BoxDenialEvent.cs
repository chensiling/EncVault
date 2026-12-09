namespace EncClicent.Contracts.Models;

/// <summary>
/// B14：EncService 从驱动事件环落盘的拒绝/状态事件，Agent 读取最近若干条
/// 后放进快照，UI 只展示、不自己解析 events.jsonl。
/// </summary>
public sealed class BoxDenialEvent
{
    /// <summary>驱动事件序列号（同一驱动 StreamId 内递增）。</summary>
    public long Sequence { get; set; }

    /// <summary>事件时间（UTC）。</summary>
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>机器类型，例如 open-denied / setinfo-denied / shadow-stale。</summary>
    public string Type { get; set; } = "";

    /// <summary>NTSTATUS 数值。</summary>
    public uint Status { get; set; }

    /// <summary>触发拒绝的文件路径。</summary>
    public string Path { get; set; } = "";

    /// <summary>面向界面的一行说明。</summary>
    public string Summary { get; set; } = "";

    /// <summary>本地时间短格式。</summary>
    public string TimeText => TimestampUtc.ToLocalTime().ToString("MM-dd HH:mm:ss");
}
