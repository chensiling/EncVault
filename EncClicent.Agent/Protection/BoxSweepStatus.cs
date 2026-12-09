using System.Text.Json;
using EncClicent.Contracts.Json;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent.Protection;

/// <summary>
/// 读取 EncService 写出的 box-status.json（Doc 14 §14.9）。Agent 不猜测扫描
/// 进度：状态文件缺失/过期/与当前 policy 根目录不一致时返回 Preparing，
/// 服务未运行时返回 Locked，绝不把未知状态说成“已保护”。
/// </summary>
internal static class BoxSweepStatus
{
    public const string FileName = "box-status.json";

    public static string GetPath(string policyFilePath)
    {
        var directory = Path.GetDirectoryName(policyFilePath);

        return string.IsNullOrWhiteSpace(directory)
            ? FileName
            : Path.Combine(directory, FileName);
    }

    public static BoxSweepView Read(
        string policyFilePath,
        DeviceStatus status,
        PolicyView policy,
        AgentLog log)
    {
        var roots = policy.Roots.Count(root => root.Enabled);

        if (roots == 0)
        {
            return Fallback(BoxSweepState.Closed, "当前没有保护根目录，盒子未开启。", roots);
        }

        if (!status.KeyServiceRunning)
        {
            return Fallback(BoxSweepState.Locked, "密钥服务未运行：盒子已锁定，无法扫描存量明文。", roots);
        }

        if (!status.DriverRunning)
        {
            return Fallback(BoxSweepState.Degraded, "驱动未运行：无法确认盒子是否已完成初始化。", roots);
        }

        var path = GetPath(policyFilePath);

        if (!File.Exists(path))
        {
            return Fallback(
                BoxSweepState.Preparing,
                "EncService 已启动，正在等待它上报盒子初始化状态。",
                roots);
        }

        try
        {
            var json = ReadAllTextWithRetry(path);
            var view = JsonSerializer.Deserialize<BoxSweepView>(json, EncJson.Pretty);

            if (view is null)
            {
                return Fallback(BoxSweepState.Degraded, "盒子状态文件为空，无法确认初始化结果。", roots);
            }

            view.Failures ??= new List<BoxSweepFailure>();

            var reportedRootCount = view.RootCount;
            view.RootCount = roots;

            // A stale file can describe the previous root set. Do not report
            // Active for a policy that EncService has not scanned yet.
            if (reportedRootCount != roots ||
                (policy.WrittenUtc is { } written &&
                 view.UpdatedUtc is { } updated &&
                 updated < written.AddSeconds(-2)))
            {
                return Fallback(
                    BoxSweepState.Preparing,
                    "策略已变更，等待 EncService 重新扫描盒子。",
                    roots);
            }

            if (view.State is BoxSweepState.Unknown or BoxSweepState.Closed)
            {
                return Fallback(BoxSweepState.Preparing, "等待 EncService 上报初始化状态。", roots);
            }

            // EncService 的状态文件是机器可读的；UI 文案在这里统一成中文，
            // 失败原因仍保留在 Failures 里。
            view.Message = view.State switch
            {
                BoxSweepState.Sweeping => "正在扫描并转换盒子内的存量明文。",
                BoxSweepState.Active => "盒子初始化完成：除 PE 外盒内文件均为密文。",
                BoxSweepState.Degraded => view.Failures.Count > 0
                    ? "部分文件未能转换：" + view.Failures[0].Path
                    : "部分文件未能转换，请查看失败列表并重新扫描。",
                BoxSweepState.Locked => "盒子已锁定。",
                BoxSweepState.Closed => "当前没有保护根目录，盒子未开启。",
                _ => "等待盒子初始化。",
            };

            return view;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Warn("读取盒子状态文件失败：" + path + "（" + exception.Message + "）");
            return Fallback(BoxSweepState.Degraded, "盒子状态文件无法读取：" + exception.Message, roots);
        }
    }

    private static string ReadAllTextWithRetry(string path)
    {
        IOException? last = null;

        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                return File.ReadAllText(path);
            }
            catch (IOException exception)
            {
                last = exception;
                Thread.Sleep(20);
            }
        }

        throw last!;
    }

    private static BoxSweepView Fallback(BoxSweepState state, string message, int roots) => new()
    {
        State = state,
        Message = message,
        RootCount = roots,
    };
}
