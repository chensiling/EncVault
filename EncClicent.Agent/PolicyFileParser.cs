using System.Text;

namespace EncClicent.Agent;

/// <summary>
/// policy.txt 的宽松读取器，只用于“首次运行导入既有配置”。
/// 写策略的一方是 <see cref="PolicyService"/>；EncService 的
/// <c>EncPolicyLoad</c> 是严格解析器（未知指令直接报错）。
///
/// 为什么导入读取要宽松：这个文件可能是 tools\dev-filter.ps1 写的，也可能是
/// 老版本 Agent 写的；只要还能认出 root= 行，就应该把盒子范围继承下来，
/// 而不是因为多了一行注释/新指令就把用户的保护目录清空。
/// </summary>
internal static class PolicyFileParser
{
    /// <summary>读取既有 policy.txt 的 root= 列表（NT 设备路径原样返回）。</summary>
    public static List<string> ReadRoots(string policyFilePath, AgentLog? log = null)
    {
        var roots = new List<string>();

        if (!File.Exists(policyFilePath))
        {
            return roots;
        }

        try
        {
            // File.ReadAllLines 会自动识别 UTF-8/UTF-16 的 BOM：dev-filter.ps1
            // 在 PowerShell 5.1 下是 UTF-8 BOM，EncService 两种都接受。
            foreach (var rawLine in File.ReadAllLines(policyFilePath, Encoding.UTF8))
            {
                var line = rawLine.Trim();

                if (line.Length == 0 || line[0] == '#')
                {
                    continue;
                }

                var equals = line.IndexOf('=');

                if (equals <= 0)
                {
                    continue;
                }

                var key = line[..equals].Trim();
                var value = line[(equals + 1)..].Trim();

                if (key.Equals("root", StringComparison.OrdinalIgnoreCase) && value.Length > 0)
                {
                    roots.Add(value);
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            log?.Warn($"读取既有 policy.txt 失败（跳过导入）：{policyFilePath}（{exception.Message}）");
        }

        return roots;
    }
}
