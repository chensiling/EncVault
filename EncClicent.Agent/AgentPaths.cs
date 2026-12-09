using System.Reflection;
using EncClicent.Contracts;

namespace EncClicent.Agent;

/// <summary>
/// Agent 的磁盘位置集合。数据目录决定配置/状态/审计/日志的位置，策略文件
/// 默认在 <c>%ProgramData%\EncVault</c>（EncService 读的固定位置），只有指定
/// <c>--data-dir</c> 时才跟着数据目录走，避免开发机上的控制台实例写坏
/// 真实驱动策略。
/// </summary>
internal sealed class AgentPaths
{
    private AgentPaths(
        string dataDirectory,
        string logPath,
        string configPath,
        string statePath,
        string auditDirectory,
        string? warning)
    {
        DataDirectory = dataDirectory;
        LogPath = logPath;
        ConfigPath = configPath;
        StatePath = statePath;
        AuditDirectory = auditDirectory;
        DataDirectoryWarning = warning;
    }

    /// <summary>Agent 数据目录（配置、状态、审计、日志）。</summary>
    public string DataDirectory { get; }

    /// <summary>agent.log 的完整路径。</summary>
    public string LogPath { get; }

    /// <summary>agent.config.json 的完整路径。</summary>
    public string ConfigPath { get; }

    /// <summary>agent.state.json 的完整路径。</summary>
    public string StatePath { get; }

    /// <summary>审计 JSONL 所在目录。</summary>
    public string AuditDirectory { get; }

    /// <summary>数据目录回落到 %LOCALAPPDATA% 时的告警文本；未回落为 null。</summary>
    public string? DataDirectoryWarning { get; }

    /// <summary>解析并准备数据目录。指定 --data-dir 时严格使用它（不可写即失败）。</summary>
    public static AgentPaths Resolve(AgentOptions options)
    {
        string dataDirectory;
        string? warning = null;

        if (!string.IsNullOrWhiteSpace(options.DataDirectory))
        {
            dataDirectory = Path.GetFullPath(options.DataDirectory);

            if (!TryPrepareDirectory(dataDirectory, out var explicitError))
            {
                throw new AgentException($"指定的数据目录不可用：{dataDirectory}（{explicitError}）", "agent_error");
            }
        }
        else
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

            if (string.IsNullOrWhiteSpace(programData))
            {
                programData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                warning = "%ProgramData% 不可用，直接使用 %LOCALAPPDATA%。";
            }

            var preferred = Path.Combine(programData, ProductInfo.DataRootName, ProductInfo.ClientDataSubdirectory);

            if (TryPrepareDirectory(preferred, out var preferredError))
            {
                dataDirectory = preferred;
            }
            else
            {
                var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                var fallback = Path.Combine(localAppData, ProductInfo.DataRootName, ProductInfo.ClientDataSubdirectory);

                if (!TryPrepareDirectory(fallback, out var fallbackError))
                {
                    throw new AgentException(
                        $"默认数据目录不可写（{preferred}：{preferredError}），" +
                        $"%LOCALAPPDATA% 回落目录也不可写（{fallback}：{fallbackError}）。" +
                        "请用 --data-dir 指定一个可写目录。",
                        "agent_error");
                }

                dataDirectory = fallback;
                warning = $"默认数据目录不可写（{preferred}：{preferredError}），已回落到 {fallback}。";
            }
        }

        return new AgentPaths(
            dataDirectory,
            Path.Combine(dataDirectory, "agent.log"),
            Path.Combine(dataDirectory, "agent.config.json"),
            Path.Combine(dataDirectory, "agent.state.json"),
            Path.Combine(dataDirectory, "audit"),
            warning);
    }

    /// <summary>默认 policy.txt：不指定 --data-dir 时是 %ProgramData%\EncVault\policy.txt。</summary>
    public static string DefaultPolicyFilePath(AgentOptions options, AgentPaths paths)
    {
        if (!string.IsNullOrWhiteSpace(options.PolicyFile))
        {
            return Path.GetFullPath(options.PolicyFile);
        }

        // 显式 --data-dir 视作隔离运行（开发/验收）：策略文件也放进去，
        // 不碰真实部署的 %ProgramData%\EncVault\policy.txt。
        if (!string.IsNullOrWhiteSpace(options.DataDirectory))
        {
            return Path.Combine(paths.DataDirectory, ProductInfo.PolicyFileName);
        }

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        if (string.IsNullOrWhiteSpace(programData))
        {
            return Path.Combine(paths.DataDirectory, ProductInfo.PolicyFileName);
        }

        return Path.Combine(programData, ProductInfo.DataRootName, ProductInfo.PolicyFileName);
    }

    /// <summary>本程序可执行文件的完整路径（注册服务时写进 ImagePath）。</summary>
    public static string ExecutablePath =>
        Environment.ProcessPath
        ?? Assembly.GetEntryAssembly()?.Location
        ?? Path.Combine(AppContext.BaseDirectory, "EncClicent.Agent.exe");

    /// <summary>创建目录并做一次真实写入探测：仅看 Directory.CreateDirectory 不够，ACL 可能只允许列目录。</summary>
    private static bool TryPrepareDirectory(string directory, out string error)
    {
        error = "";

        try
        {
            Directory.CreateDirectory(directory);
            var probe = Path.Combine(directory, ".write-probe-" + Guid.NewGuid().ToString("N"));
            File.WriteAllBytes(probe, new byte[] { 1 });
            File.Delete(probe);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            error = exception.Message;
            return false;
        }
    }
}
