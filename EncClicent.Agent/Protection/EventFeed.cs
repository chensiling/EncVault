using System.Globalization;
using System.Text.Json;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent.Protection;

/// <summary>
/// B14：读取 EncService 落盘的 events.jsonl 最近若干条，供 Agent 快照/UI 展示。
/// 只读最后 20 行，避免事件文件增长后每次快照都全量扫描；事件文件损坏时返回空
/// 列表而不是让整个快照失败。
/// </summary>
internal static class EventFeed
{
    private const int MaxEvents = 20;

    public static List<BoxDenialEvent> ReadRecent(string policyFilePath)
    {
        var result = new List<BoxDenialEvent>();

        try
        {
            var directory = Path.GetDirectoryName(policyFilePath);
            if (string.IsNullOrWhiteSpace(directory))
            {
                return result;
            }

            var eventFiles = Directory.EnumerateFiles(directory, "events*.jsonl")
                .OrderBy(File.GetLastWriteTimeUtc)
                .ThenBy(path => string.Equals(Path.GetFileName(path), "events.jsonl", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
                .ToList();

            if (eventFiles.Count == 0)
            {
                return result;
            }

            // B14 rotation renames the active file to events-*.jsonl; the newest
            // denial can therefore be in a rotated file. Read the tail of every
            // file (rotated first, current last) rather than only events.jsonl.
            var lines = new List<string>();

            foreach (var eventFile in eventFiles)
            {
                try
                {
                    lines.AddRange(File.ReadLines(eventFile).TakeLast(MaxEvents));
                }
                catch
                {
                    // A file can be renamed between enumeration and open; skip it.
                }
            }

            foreach (var line in lines.TakeLast(MaxEvents))
            {
                var parsed = Parse(line);
                if (parsed is not null)
                {
                    result.Add(parsed);
                }
            }
        }
        catch
        {
            // 事件是辅助展示，不能阻断主快照。
        }

        result.Reverse();
        return result;
    }

    private static BoxDenialEvent? Parse(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(line);
            var root = document.RootElement;

            var type = root.TryGetProperty("type", out var typeElement)
                ? typeElement.GetString() ?? ""
                : "";
            var timestampText = root.TryGetProperty("time", out var timeElement)
                ? timeElement.GetString() ?? ""
                : "";

            uint status = 0;
            if (root.TryGetProperty("status", out var statusElement))
            {
                if (statusElement.ValueKind == JsonValueKind.Number &&
                    statusElement.TryGetUInt32(out var numericStatus))
                {
                    status = numericStatus;
                }
                else if (statusElement.ValueKind == JsonValueKind.String)
                {
                    var statusText = statusElement.GetString() ?? "";
                    if (statusText.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    {
                        uint.TryParse(statusText[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out status);
                    }
                    else
                    {
                        uint.TryParse(statusText, out status);
                    }
                }
            }

            DateTimeOffset.TryParse(timestampText, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var timestamp);

            return new BoxDenialEvent
            {
                Sequence = root.TryGetProperty("seq", out var seq) && seq.TryGetInt64(out var sequence) ? sequence : 0,
                TimestampUtc = timestamp == default ? DateTimeOffset.UtcNow : timestamp,
                Type = type,
                Status = status,
                Path = root.TryGetProperty("path", out var pathElement) ? pathElement.GetString() ?? "" : "",
                Summary = Describe(type),
            };
        }
        catch
        {
            return null;
        }
    }

    private static string Describe(string type) => type switch
    {
        "open-denied" => "打开被拒绝 · 受控应用不能越过加密盒子访问该文件",
        "setinfo-denied" => "重命名/写入被拒绝 · 受控应用不能把明文导出到非白名单路径",
        "shadow-stale" => "B 镜像已过期 · 驱动已拒绝旧明文视图",
        "service-lost" => "密钥服务断开 · 加密文件 fail closed",
        _ => "驱动事件 · " + type,
    };
}
