using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EncClicent.Contracts.Json;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>
/// 审计日志（Doc 12.9.2 audit_events、Doc 12.10 第 12 条）。
///
/// 落盘：<c>audit\audit-yyyyMMdd.jsonl</c>，每条一行 compact JSON，append-only；
/// 每条记录 <c>PrevHash</c> 与前一条的 <c>Hash</c>，形成 SHA-256 哈希链。
/// 删改中间任意一条，下一次 QueryAudit 的链校验都会暴露。
///
/// 设计取舍：
///  * 哈希链是“本机防篡改”的下限，不是完整防伪——有管理员权限的人可以重建整条链。
///    真正的锚定要等服务端接入后把链头提交上去（Doc 12.4）。本地这层现在就能验证。
///  * 序号全局递增、跨天跨重启连续：启动时扫描所有分日文件恢复链尾。
///  * 序列化用 Contracts 的 EncJson.Compact，枚举写字符串，类别改名不会错位。
/// </summary>
internal sealed class AuditLog
{
    private readonly string _directory;
    private readonly AgentLog _log;
    private readonly object _gate = new();

    private long _sequence;
    private string _previousHash = "";

    public AuditLog(string directory, AgentLog log)
    {
        _directory = directory;
        _log = log;
        Directory.CreateDirectory(directory);
        RecoverChainTail();
    }

    /// <summary>审计目录。</summary>
    public string DirectoryPath => _directory;

    /// <summary>当前链尾序号（下一条会 +1）。</summary>
    public long CurrentSequence
    {
        get
        {
            lock (_gate)
            {
                return _sequence;
            }
        }
    }

    /// <summary>写入一条审计事件并返回（含 Sequence/Hash/PrevHash）。写失败会回滚链尾并抛异常。</summary>
    public AuditEvent Append(
        AuditCategory category,
        string action,
        string actor,
        string deviceId,
        string target,
        string result,
        string detail = "")
    {
        lock (_gate)
        {
            var sequence = _sequence + 1;
            var previousHash = _previousHash;

            var record = new AuditEvent
            {
                Sequence = sequence,
                Id = Guid.NewGuid().ToString("N"),
                TimestampUtc = DateTimeOffset.UtcNow,
                Category = category,
                Action = action,
                Actor = actor,
                DeviceId = deviceId,
                Target = target ?? "",
                Result = result ?? "",
                Detail = detail ?? "",
                PrevHash = previousHash,
            };

            record.Hash = ComputeHash(record);

            try
            {
                AppendLine(record);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // 回滚链尾，保证内存里的链和磁盘上的链一致；调用方决定是否让业务失败。
                _log.Error($"审计写入失败（序 {sequence}，{action}）：{exception.Message}");
                throw new AgentException($"审计日志写入失败：{exception.Message}", "agent_error", exception);
            }

            _sequence = sequence;
            _previousHash = record.Hash;
            return record;
        }
    }

    /// <summary>按条件查询（最新优先）并校验整条哈希链。</summary>
    public AuditQueryResult Query(AuditQuery? query)
    {
        query ??= new AuditQuery();
        var take = query.Take <= 0 ? 200 : Math.Min(query.Take, 5000);

        var (events, parseProblems, scanned) = ReadAllEvents();
        var (chainState, chainMessage) = ValidateChain(events, parseProblems);

        IEnumerable<AuditEvent> filtered = events;

        if (query.Category is not null)
        {
            filtered = filtered.Where(item => item.Category == query.Category.Value);
        }

        if (query.FromUtc is not null)
        {
            var from = query.FromUtc.Value;
            filtered = filtered.Where(item => item.TimestampUtc >= from);
        }

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            var keyword = query.Search.Trim();
            filtered = filtered.Where(item =>
                Contains(item.Action, keyword) ||
                Contains(item.Target, keyword) ||
                Contains(item.Actor, keyword) ||
                Contains(item.Detail, keyword));
        }

        var selected = filtered
            .OrderByDescending(item => item.Sequence)
            .Take(take)
            .ToList();

        return new AuditQueryResult
        {
            Events = selected,
            ChainState = chainState,
            ChainMessage = chainMessage,
            TotalScanned = scanned,
        };
    }

    /// <summary>
    /// 单条事件的规范化哈希。字段顺序与分隔符固定，用数字类别（枚举改名不
    /// 影响历史链），时间统一转 UTC 的往返格式。修改这个函数会让既有审计链
    /// 全部校验失败，属于破坏性变更，必须服务端锚定/迁移方案一起改。
    /// </summary>
    internal static string ComputeHash(AuditEvent record)
    {
        var builder = new StringBuilder(256);
        builder.Append(record.Sequence.ToString(CultureInfo.InvariantCulture)).Append('\n');
        builder.Append(record.Id).Append('\n');
        builder.Append(record.TimestampUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)).Append('\n');
        builder.Append(((int)record.Category).ToString(CultureInfo.InvariantCulture)).Append('\n');
        builder.Append(record.Action).Append('\n');
        builder.Append(record.Actor).Append('\n');
        builder.Append(record.DeviceId).Append('\n');
        builder.Append(record.Target).Append('\n');
        builder.Append(record.Result).Append('\n');
        builder.Append(record.Detail).Append('\n');
        builder.Append(record.PrevHash);

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(builder.ToString()))).ToLowerInvariant();
    }

    private static bool Contains(string? value, string keyword) =>
        !string.IsNullOrEmpty(value) && value.Contains(keyword, StringComparison.OrdinalIgnoreCase);

    /// <summary>启动时恢复链尾：按文件名（日期）顺序扫描，取最后一条可解析事件的 Sequence/Hash。</summary>
    private void RecoverChainTail()
    {
        var (events, parseProblems, _) = ReadAllEvents();

        if (events.Count > 0)
        {
            var last = events[^1];
            _sequence = last.Sequence;
            _previousHash = last.Hash;
        }

        if (parseProblems.Count > 0)
        {
            _log.Warn("审计文件存在无法解析的行（可能上次写入被中断）：" + parseProblems[0]);
        }

        _log.Info($"审计链已恢复：目录 {_directory}，链尾序号 {_sequence}。");
    }

    private List<string> EnumerateAuditFiles()
    {
        if (!Directory.Exists(_directory))
        {
            return new List<string>();
        }

        return Directory
            .GetFiles(_directory, "audit-*.jsonl", SearchOption.TopDirectoryOnly)
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>按“文件顺序 + 文件内行顺序”读出全部事件，同时收集不可解析行。</summary>
    private (List<AuditEvent> Events, List<string> ParseProblems, int Scanned) ReadAllEvents()
    {
        var events = new List<AuditEvent>();
        var problems = new List<string>();
        var scanned = 0;

        foreach (var file in EnumerateAuditFiles())
        {
            var lineNumber = 0;
            IEnumerable<string> lines;

            try
            {
                lines = File.ReadLines(file, Encoding.UTF8);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                problems.Add($"无法读取 {Path.GetFileName(file)}：{exception.Message}");
                continue;
            }

            try
            {
                foreach (var line in lines)
                {
                    lineNumber++;
                    scanned++;

                    if (string.IsNullOrWhiteSpace(line))
                    {
                        continue;
                    }

                    try
                    {
                        var record = JsonSerializer.Deserialize<AuditEvent>(line, EncJson.Compact);

                        if (record is null || string.IsNullOrEmpty(record.Hash))
                        {
                            problems.Add($"{Path.GetFileName(file)}:{lineNumber} 缺少字段");
                            continue;
                        }

                        events.Add(record);
                    }
                    catch (JsonException exception)
                    {
                        problems.Add($"{Path.GetFileName(file)}:{lineNumber} 无法解析：{exception.Message}");
                    }
                }
            }
            catch (IOException exception)
            {
                problems.Add($"读取 {Path.GetFileName(file)} 中断：{exception.Message}");
            }

            _ = lineNumber;
        }

        return (events, problems, scanned);
    }

    /// <summary>校验：序号从 1 连续递增、PrevHash 等于前一条 Hash、Hash 与重算一致、无损坏行。</summary>
    private static (AuditChainState State, string Message) ValidateChain(List<AuditEvent> events, List<string> parseProblems)
    {
        if (events.Count == 0 && parseProblems.Count == 0)
        {
            return (AuditChainState.Empty, "暂无审计事件。");
        }

        var expectedSequence = 1L;
        var expectedPrevious = "";

        for (var index = 0; index < events.Count; index++)
        {
            var item = events[index];

            if (item.Sequence != expectedSequence)
            {
                return (
                    AuditChainState.Broken,
                    $"哈希链在第 {index + 1} 条断裂：序号应为 {expectedSequence}，实际为 {item.Sequence}（事件 {item.Id}）。");
            }

            if (!string.Equals(item.PrevHash, expectedPrevious, StringComparison.Ordinal))
            {
                return (
                    AuditChainState.Broken,
                    $"哈希链在第 {index + 1} 条（序号 {item.Sequence}）断裂：PrevHash 与前一条 Hash 不一致，事件可能被删除或替换。");
            }

            var recomputed = ComputeHash(item);

            if (!string.Equals(recomputed, item.Hash, StringComparison.OrdinalIgnoreCase))
            {
                return (
                    AuditChainState.Broken,
                    $"哈希链在第 {index + 1} 条（序号 {item.Sequence}）断裂：事件内容被篡改（重算哈希不一致）。");
            }

            expectedSequence++;
            expectedPrevious = item.Hash;
        }

        if (parseProblems.Count > 0)
        {
            return (AuditChainState.Broken, "审计文件存在损坏行：" + parseProblems[0]);
        }

        return (AuditChainState.Valid, $"已校验 {events.Count} 条事件，哈希链完整。");
    }

    private void AppendLine(AuditEvent record)
    {
        var path = Path.Combine(
            _directory,
            "audit-" + record.TimestampUtc.ToLocalTime().ToString("yyyyMMdd", CultureInfo.InvariantCulture) + ".jsonl");

        var line = JsonSerializer.Serialize(record, EncJson.Compact) + "\n";

        using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        using var writer = new StreamWriter(stream, AtomicFile.Utf8NoBom);
        writer.Write(line);
        writer.Flush();
        stream.Flush(flushToDisk: false);
    }
}
