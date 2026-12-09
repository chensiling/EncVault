using System.Text.Json;
using EncClicent.Contracts.Json;

namespace EncClicent.Contracts.Models;

/// <summary>
/// 包内配置（<c>ui\config.json</c> 或包根 <c>config.json</c>）。
///
/// 定位规则见 <see cref="PackageConfigLoader"/>：客户/测试员拿到包后只需要
/// <c>ui\EncClicent.exe</c>（测试时加 <c>--test</c>），服务端地址、证书 pin、
/// 注册码由部署方在打包后写入这个文件，UI/Agent 启动时读取。
/// </summary>
public sealed class PackageConfig
{
    /// <summary>服务端连接参数；为空表示继续使用 ProgramData 里已有的配置。</summary>
    public PackageServerConfig? Server { get; set; }

    /// <summary>测试/诊断参数；<c>--test</c> 命令行开关优先。</summary>
    public PackageTestConfig? Test { get; set; }
}

/// <summary>包内配置的 server 段。</summary>
public sealed class PackageServerConfig
{
    /// <summary>服务端基址，例如 https://192.168.1.5:8455；空=不覆盖。</summary>
    public string Url { get; set; } = "";

    /// <summary>服务端证书 DER SHA-256（64 hex）；自签测试证书必填。</summary>
    public string CertPin { get; set; } = "";

    /// <summary>设备注册码；空=不自动注册。</summary>
    public string EnrollCode { get; set; } = "";

    /// <summary>是否启用服务端文件下发；null=保持 ProgramData 的设置。</summary>
    public bool? DeliveryEnabled { get; set; }
}

/// <summary>包内配置的 test 段。</summary>
public sealed class PackageTestConfig
{
    /// <summary>默认是否进入测试模式（命令行 --test 优先）。</summary>
    public bool Enabled { get; set; }

    /// <summary>证据/日志目录；空=包内 log\。</summary>
    public string LogDirectory { get; set; } = "";
}

/// <summary>
/// 包内 config.json 的查找与读取。UI 的基目录是 <c>包\ui</c>，Agent 的基目录是
/// <c>包\agent</c>，所以同时接受“exe 同目录 / 包根 / 包\ui / 包\agent”几种布局。
/// 找不到或解析失败时返回 null，由调用方回落到 ProgramData 配置，绝不让客户端启动失败。
/// </summary>
public static class PackageConfigLoader
{
    /// <summary>测试/部署脚本覆盖配置路径的环境变量。</summary>
    public const string EnvironmentVariable = "ENCVault_PACKAGE_CONFIG";

    /// <summary>返回实际使用的 config.json 路径；没有返回 null。</summary>
    public static string? Locate(string baseDirectory)
    {
        var candidates = new List<string>();

        try
        {
            var overridePath = Environment.GetEnvironmentVariable(EnvironmentVariable);
            if (!string.IsNullOrWhiteSpace(overridePath))
            {
                candidates.Add(Path.GetFullPath(overridePath.Trim().Trim('"')));
            }
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            // 环境变量非法时忽略，继续按包布局查找。
        }

        var baseFull = Path.GetFullPath(baseDirectory);
        candidates.Add(Path.Combine(baseFull, "config.json"));
        candidates.Add(Path.GetFullPath(Path.Combine(baseFull, "..", "config.json")));
        candidates.Add(Path.GetFullPath(Path.Combine(baseFull, "..", "ui", "config.json")));
        candidates.Add(Path.GetFullPath(Path.Combine(baseFull, "..", "agent", "config.json")));
        candidates.Add(Path.GetFullPath(Path.Combine(baseFull, "..", "..", "config.json")));

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var candidate in candidates)
        {
            if (!seen.Add(candidate))
            {
                continue;
            }

            try
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // 不可读的候选跳过。
            }
        }

        return null;
    }

    /// <summary>读取包内配置；失败时返回 null 并通过 <paramref name="error"/> 说明原因。</summary>
    public static PackageConfig? TryLoad(string baseDirectory, out string path, out string error)
    {
        path = "";
        error = "";

        var located = Locate(baseDirectory);
        if (located is null)
        {
            return null;
        }

        path = located;

        try
        {
            var text = File.ReadAllText(located);
            return JsonSerializer.Deserialize<PackageConfig>(text, EncJson.Pretty) ?? new PackageConfig();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            error = exception.Message;
            return null;
        }
    }
}
