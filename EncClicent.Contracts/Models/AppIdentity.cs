namespace EncClicent.Contracts.Models;

/// <summary>
/// 应用的内容身份（Doc 12.4.1）。路径只是辅助字段，不是身份本身：
/// 同路径替换 exe 就能绕过纯路径白名单，所以判定必须能落到
/// SHA-256 + 签名者 + 产品/版本 + 进程启动 key 上。
/// </summary>
public sealed class AppIdentity
{
    /// <summary>镜像文件的 SHA-256（小写十六进制）。</summary>
    public string Sha256 { get; set; } = "";

    /// <summary>Authenticode 签名证书指纹（小写十六进制，无分隔符）；未签名为空。</summary>
    public string SignerThumbprint { get; set; } = "";

    /// <summary>签名证书 Subject（DN）。</summary>
    public string SignerSubject { get; set; } = "";

    /// <summary>文件版本信息中的产品名。</summary>
    public string ProductName { get; set; } = "";

    /// <summary>文件版本信息中的产品版本。</summary>
    public string ProductVersion { get; set; } = "";

    /// <summary>发布者（文件版本信息 CompanyName）。</summary>
    public string Publisher { get; set; } = "";

    /// <summary>镜像的 DOS 路径（进程启动时的路径）。</summary>
    public string ImagePath { get; set; } = "";

    /// <summary>镜像文件大小（字节）。</summary>
    public long FileSize { get; set; }

    /// <summary>镜像文件最后写入 UTC 时间。</summary>
    public DateTimeOffset? LastWriteTimeUtc { get; set; }

    /// <summary>是否带 Authenticode 签名。</summary>
    public bool IsSigned => !string.IsNullOrWhiteSpace(SignerThumbprint);

    /// <summary>界面上优先显示的短名称：产品名 → 文件版本描述 → 文件名。</summary>
    public string DisplayName
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(ProductName))
            {
                return ProductName;
            }

            if (!string.IsNullOrWhiteSpace(ImagePath))
            {
                return Path.GetFileName(ImagePath);
            }

            return string.IsNullOrWhiteSpace(Sha256) ? "未知应用" : "应用 " + Sha256[..Math.Min(8, Sha256.Length)];
        }
    }

    /// <summary>SHA-256 的短形式，用于列表展示。</summary>
    public string Sha256Short => string.IsNullOrEmpty(Sha256) ? "" : Sha256[..Math.Min(16, Sha256.Length)];

    /// <summary>签名者短形式：取 CN= 的值，取不到就用 Subject 原文。</summary>
    public string SignerShort
    {
        get
        {
            if (string.IsNullOrWhiteSpace(SignerSubject))
            {
                return IsSigned ? "已签名（未知主体）" : "未签名";
            }

            var cn = SignerSubject
                .Split(',', StringSplitOptions.TrimEntries)
                .FirstOrDefault(part => part.StartsWith("CN=", StringComparison.OrdinalIgnoreCase));

            return cn is null ? SignerSubject : cn[3..];
        }
    }
}
