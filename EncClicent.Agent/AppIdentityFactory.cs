using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EncClicent.Contracts.Models;

namespace EncClicent.Agent;

/// <summary>
/// 应用内容身份工厂（Doc 12.4.1 / 12.5.3）：SHA-256 + Authenticode 签名者 +
/// 产品/版本/公司名。路径只是辅助字段，不能单独作为准入依据。
///
/// 性能：默认应用列表每次快照都可能重建，VS Code 的 Code.exe 有上百 MB；
/// 这里按 (路径, 大小, 最后写入时间) 缓存身份，避免每次快照都重算哈希。
/// </summary>
internal sealed class AppIdentityFactory
{
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromMinutes(5);
    private const int MaxCacheEntries = 256;

    private readonly AgentLog _log;
    private readonly object _gate = new();
    private readonly Dictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    public AppIdentityFactory(AgentLog log)
    {
        _log = log;
    }

    /// <summary>
    /// 计算镜像身份。文件不存在/不可读返回 false 并给出清晰中文原因；
    /// “未签名”不是错误（IsSigned=false），证书读取失败按未签名处理
    /// （系统目录里很多程序是 catalog 签名，CreateFromSignedFile 读不到嵌入签名，
    /// 这不是故障，不能因此拒绝展示应用）。
    /// </summary>
    public bool TryCreate(string imagePath, out AppIdentity identity, out string error)
    {
        identity = new AppIdentity();
        error = "";

        if (string.IsNullOrWhiteSpace(imagePath))
        {
            error = "镜像路径为空";
            return false;
        }

        string fullPath;

        try
        {
            fullPath = Path.GetFullPath(imagePath.Trim());
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            error = $"镜像路径无效：{imagePath}（{exception.Message}）";
            return false;
        }

        FileInfo info;

        try
        {
            info = new FileInfo(fullPath);

            if (!info.Exists)
            {
                error = $"镜像文件不存在：{fullPath}";
                return false;
            }

            _ = info.Length;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            error = $"无法读取镜像文件信息：{fullPath}（{exception.Message}）";
            return false;
        }

        var length = info.Length;
        var lastWriteUtc = info.LastWriteTimeUtc;

        lock (_gate)
        {
            if (_cache.TryGetValue(fullPath, out var cached) &&
                cached.Length == length &&
                cached.LastWriteUtc == lastWriteUtc &&
                DateTimeOffset.UtcNow - cached.CachedAt < CacheLifetime)
            {
                identity = cached.Identity;
                return true;
            }
        }

        string sha256;

        try
        {
            sha256 = ComputeSha256(fullPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            error = $"无法读取镜像内容（权限或占用）：{fullPath}（{exception.Message}）";
            return false;
        }

        var created = new AppIdentity
        {
            Sha256 = sha256,
            ImagePath = fullPath,
            FileSize = length,
            LastWriteTimeUtc = new DateTimeOffset(DateTime.SpecifyKind(lastWriteUtc, DateTimeKind.Utc)),
        };

        FillAuthenticode(created, fullPath);
        FillVersionInfo(created, fullPath);

        lock (_gate)
        {
            PruneCache();

            _cache[fullPath] = new CacheEntry
            {
                Identity = created,
                Length = length,
                LastWriteUtc = lastWriteUtc,
                CachedAt = DateTimeOffset.UtcNow,
            };
        }

        identity = created;
        return true;
    }

    /// <summary>流式 SHA-256，全小写十六进制。</summary>
    public static string ComputeSha256(string path)
    {
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 1024 * 1024,
            FileOptions.SequentialScan);

        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private void FillAuthenticode(AppIdentity identity, string path)
    {
        try
        {
            var certificate = X509Certificate.CreateFromSignedFile(path);

            using var certificate2 = new X509Certificate2(certificate);
            identity.SignerThumbprint = certificate2.Thumbprint.ToLowerInvariant();
            identity.SignerSubject = certificate2.Subject;
        }
        catch (CryptographicException)
        {
            // 没有嵌入 Authenticode 签名（或只有 catalog 签名）：按未签名处理。
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            _log.Warn($"读取 Authenticode 签名失败（按未签名处理）：{path}（{exception.Message}）");
        }
    }

    private static void FillVersionInfo(AppIdentity identity, string path)
    {
        try
        {
            var version = FileVersionInfo.GetVersionInfo(path);
            identity.ProductName = (version.ProductName ?? "").Trim();
            identity.ProductVersion = (version.ProductVersion ?? version.FileVersion ?? "").Trim();
            identity.Publisher = (version.CompanyName ?? "").Trim();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // 不是 PE 或版本资源损坏：留空，调用方仍可用 SHA-256 做身份。
        }
    }

    private void PruneCache()
    {
        if (_cache.Count < MaxCacheEntries)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var expired = _cache.Where(pair => now - pair.Value.CachedAt >= CacheLifetime)
            .Select(pair => pair.Key)
            .ToList();

        foreach (var key in expired)
        {
            _cache.Remove(key);
        }

        if (_cache.Count < MaxCacheEntries)
        {
            return;
        }

        foreach (var key in _cache.OrderBy(pair => pair.Value.CachedAt).Take(_cache.Count - MaxCacheEntries + 16).Select(pair => pair.Key).ToList())
        {
            _cache.Remove(key);
        }
    }

    private sealed class CacheEntry
    {
        public AppIdentity Identity { get; init; } = new();

        public long Length { get; init; }

        public DateTime LastWriteUtc { get; init; }

        public DateTimeOffset CachedAt { get; init; }
    }
}
