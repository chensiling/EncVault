namespace EncClicent.Contracts.Models;

/// <summary>操作类型：读取 / 写入 / 改名 / 删除。</summary>
public enum BoxFileOperationKind
{
    Read = 0,
    Write = 1,
    Rename = 2,
    Delete = 3,
    MoveOut = 4,
    MoveIn = 5,
}

/// <summary>驱动对本次操作的结果。</summary>
public enum BoxFileOperationResult
{
    Allow = 0,
    Deny = 1,
}

/// <summary>事件发生时文件本身的加密状态，二者必居其一。</summary>
public enum BoxFileEncryptionState
{
    Encrypted = 0,
    Plaintext = 1,
}

/// <summary>
/// B22-2c 总览页事件：一条盒内文件操作记录。驱动/Service 落盘 file-ops.jsonl，
/// Agent 读取最近若干条；UI 只消费这个模型，不直接解析 jsonl。
/// </summary>
public sealed class BoxFileOperationEvent
{
    public long Sequence { get; set; }

    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>进程镜像名，例如 notepad.exe；概要行只显示它。</summary>
    public string ProcessName { get; set; } = "";

    public int ProcessId { get; set; }

    /// <summary>进程完整路径（详情用；进程已退出时可能为空）。</summary>
    public string ProcessPath { get; set; } = "";

    public bool Trusted { get; set; }

    public BoxFileOperationKind Operation { get; set; }

    public BoxFileOperationResult Result { get; set; }

    public BoxFileEncryptionState Encryption { get; set; }

    /// <summary>事件发生时的路径快照；历史行不得被后续改名改写。</summary>
    public string Path { get; set; } = "";

    /// <summary>改名/移出前的路径快照；无则为空。</summary>
    public string PreviousPath { get; set; } = "";

    /// <summary>失败时的 NTSTATUS 数值。</summary>
    public uint Status { get; set; }

    /// <summary>空/状态信息；可为空。</summary>
    public string Note { get; set; } = "";

    public string TimeText => TimestampUtc.ToLocalTime().ToString("MM-dd HH:mm:ss");

    public string ProcessText => string.IsNullOrWhiteSpace(ProcessName)
        ? "未知进程"
        : ProcessId > 0
            ? $"{ProcessName} · PID {ProcessId}"
            : ProcessName;

    public string OperationText => Operation switch
    {
        BoxFileOperationKind.Read => "读取",
        BoxFileOperationKind.Write => "写入",
        BoxFileOperationKind.Rename => "改名",
        BoxFileOperationKind.Delete => "删除",
        BoxFileOperationKind.MoveOut => "移除",
        BoxFileOperationKind.MoveIn => "移入",
        _ => "操作",
    };

    public string ResultText => Result == BoxFileOperationResult.Allow ? "允许" : "拒绝";

    public string ResultPill => Result == BoxFileOperationResult.Allow ? "success" : "danger";

    public string EncryptionText => Encryption == BoxFileEncryptionState.Encrypted ? "已加密" : "未加密";

    public string EncryptionPill => Encryption == BoxFileEncryptionState.Encrypted ? "info" : "warning";

    public string FileName => string.IsNullOrWhiteSpace(Path)
        ? "—"
        : System.IO.Path.GetFileName(Path.TrimEnd('\\'));

    public string FullPathText => string.IsNullOrWhiteSpace(Path) ? "—" : Path;

    public string PreviousPathText => string.IsNullOrWhiteSpace(PreviousPath) ? "—" : PreviousPath;

    public string ProcessPathText => string.IsNullOrWhiteSpace(ProcessPath) ? "—" : ProcessPath;

    public string TrustedText => Trusted ? "是" : "否";

    public string StatusText => Status == 0 ? "—" : $"0x{Status:X8}";

    public string NoteText => string.IsNullOrWhiteSpace(Note) ? "—" : Note;
}
