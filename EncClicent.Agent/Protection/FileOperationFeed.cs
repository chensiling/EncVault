using System.Globalization;
using System.Text.Json;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent.Protection;

/// <summary>
/// B22-2c：读取 EncService 落盘的 file-ops.jsonl（及其轮转文件）最近若干条。
/// 事件文件不存在/损坏时返回空列表，不阻断主快照。
/// </summary>
internal static class FileOperationFeed
{
    private const int MaxEvents = 20;

    public static List<BoxFileOperationEvent> ReadRecent(string policyFilePath)
    {
        var result = new List<BoxFileOperationEvent>();

        try
        {
            var directory = Path.GetDirectoryName(policyFilePath);
            if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
            {
                return result;
            }

            var files = Directory.EnumerateFiles(directory, "file-ops*.jsonl")
                .OrderBy(File.GetLastWriteTimeUtc)
                .ThenBy(path => string.Equals(Path.GetFileName(path), "file-ops.jsonl", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
                .ToList();

            if (files.Count == 0)
            {
                return result;
            }

            var lines = new List<string>();
            foreach (var file in files)
            {
                try
                {
                    lines.AddRange(File.ReadLines(file).TakeLast(MaxEvents));
                }
                catch
                {
                    // A rotated file can disappear between enumeration and open.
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
            // Dashboard telemetry must never fail the snapshot.
        }

        result.Reverse();
        return result;
    }

    private static BoxFileOperationEvent? Parse(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(line);
            var root = document.RootElement;

            var timeText = GetString(root, "time");
            DateTimeOffset.TryParse(timeText, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var timestamp);

            ulong status = 0;
            if (root.TryGetProperty("status", out var statusElement))
            {
                if (statusElement.ValueKind == JsonValueKind.Number && statusElement.TryGetUInt64(out var numeric))
                {
                    status = numeric;
                }
                else if (statusElement.ValueKind == JsonValueKind.String)
                {
                    var text = statusElement.GetString() ?? "";
                    if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    {
                        ulong.TryParse(text[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out status);
                    }
                    else
                    {
                        ulong.TryParse(text, out status);
                    }
                }
            }

            return new BoxFileOperationEvent
            {
                Sequence = root.TryGetProperty("seq", out var seq) && seq.TryGetInt64(out var sequence) ? sequence : 0,
                TimestampUtc = timestamp == default ? DateTimeOffset.UtcNow : timestamp,
                ProcessName = GetString(root, "processName"),
                ProcessId = (int)(root.TryGetProperty("pid", out var pid) && pid.TryGetInt32(out var processId) ? processId : 0),
                ProcessPath = GetString(root, "processPath"),
                Trusted = root.TryGetProperty("trusted", out var trusted) && trusted.ValueKind == JsonValueKind.True,
                Operation = ParseOperation(GetString(root, "operation")),
                Result = ParseResult(GetString(root, "result")),
                Encryption = ParseEncryption(GetString(root, "encryption")),
                Path = GetString(root, "path"),
                PreviousPath = GetString(root, "previousPath"),
                Status = (uint)Math.Min(status, uint.MaxValue),
                Note = GetString(root, "note"),
            };
        }
        catch
        {
            return null;
        }
    }

    private static string GetString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.String
            ? element.GetString() ?? ""
            : "";

    private static BoxFileOperationKind ParseOperation(string value) => value.ToLowerInvariant() switch
    {
        "write" => BoxFileOperationKind.Write,
        "rename" => BoxFileOperationKind.Rename,
        "delete" => BoxFileOperationKind.Delete,
        "moveout" => BoxFileOperationKind.MoveOut,
        "movein" => BoxFileOperationKind.MoveIn,
        _ => BoxFileOperationKind.Read,
    };

    private static BoxFileOperationResult ParseResult(string value) =>
        string.Equals(value, "deny", StringComparison.OrdinalIgnoreCase)
            ? BoxFileOperationResult.Deny
            : BoxFileOperationResult.Allow;

    private static BoxFileEncryptionState ParseEncryption(string value) =>
        string.Equals(value, "encrypted", StringComparison.OrdinalIgnoreCase)
            ? BoxFileEncryptionState.Encrypted
            : BoxFileEncryptionState.Plaintext;
}
