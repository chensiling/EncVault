using System.Text.Json.Serialization;

namespace EncClicent.Contracts.Models;

/// <summary>盒子初始化/存量明文扫描状态（Doc 14 §14.3.1）。</summary>
public enum BoxSweepState
{
    /// <summary>还没有 EncService 状态（或旧版本服务）。</summary>
    Unknown = 0,

    /// <summary>没有任何保护根目录，盒子关闭。</summary>
    Closed = 1,

    /// <summary>驱动/密钥服务已启动，EncService 正在准备扫描。</summary>
    Preparing = 2,

    /// <summary>正在扫描并转换存量明文。</summary>
    Sweeping = 3,

    /// <summary>首次扫描完成且没有失败，盒子已保护。</summary>
    Active = 4,

    /// <summary>扫描/转换有失败文件，盒子未达到全密文不变式。</summary>
    Degraded = 5,

    /// <summary>密钥服务未运行，盒子已锁定（fail closed）。</summary>
    Locked = 6,
}

/// <summary>一个转换失败的盒子文件。</summary>
public sealed class BoxSweepFailure
{
    /// <summary>文件 DOS 路径。</summary>
    public string Path { get; set; } = "";

    /// <summary>可读失败原因（EncService 给出）。</summary>
    public string Reason { get; set; } = "";
}

/// <summary>
/// EncService 写入、Agent 读取的盒子初始化状态。UI 在首次扫描完成前
/// 不能显示“已保护”；Degraded 必须展示失败计数/失败文件。
/// </summary>
public sealed class BoxSweepView
{
    /// <summary>状态文件 schema，当前为 1。</summary>
    public int Schema { get; set; } = 1;

    /// <summary>当前状态。</summary>
    public BoxSweepState State { get; set; } = BoxSweepState.Unknown;

    /// <summary>首扫已结束、正在进行周期重扫时为 true；此时 State 仍可为 Active。</summary>
    public bool Scanning { get; set; }

    /// <summary>给 UI 直接显示的一句话说明。</summary>
    public string Message { get; set; } = "";

    /// <summary>当前根目录数。</summary>
    public int RootCount { get; set; }

    /// <summary>本轮预扫描得到的总文件数。</summary>
    public long TotalFiles { get; set; }

    /// <summary>已处理文件数。</summary>
    public long ScannedFiles { get; set; }

    /// <summary>已转换明文数。</summary>
    public long ConvertedFiles { get; set; }

    /// <summary>本来已是密文的文件数。</summary>
    public long EncryptedFiles { get; set; }

    /// <summary>按 PE 例外跳过的文件数。</summary>
    public long PeFiles { get; set; }

    /// <summary>失败文件数。</summary>
    public long FailedFiles { get; set; }

    /// <summary>正在处理的文件（扫描中才有）。</summary>
    public string CurrentPath { get; set; } = "";

    /// <summary>状态文件最后更新时间（UTC）。</summary>
    public DateTimeOffset? UpdatedUtc { get; set; }

    /// <summary>最近失败文件（最多 50 条，不静默吞掉）。</summary>
    public List<BoxSweepFailure> Failures { get; set; } = new();

    /// <summary>本轮是否已处理完（用于 UI 显示进度条）。</summary>
    [JsonIgnore]
    public bool HasProgress => TotalFiles > 0;

    /// <summary>0–100 的扫描进度；扫描完成/已保护时为 100。</summary>
    [JsonIgnore]
    public double ProgressPercent
    {
        get
        {
            if (TotalFiles <= 0)
            {
                return State == BoxSweepState.Active ? 100 : 0;
            }

            return Math.Clamp(100.0 * ScannedFiles / TotalFiles, 0, 100);
        }
    }

    /// <summary>是否存在失败文件。</summary>
    [JsonIgnore]
    public bool HasFailures => FailedFiles > 0 || Failures.Count > 0;
}
