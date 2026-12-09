using System.Text;

namespace EncClicent.Agent;

/// <summary>
/// 原子写文件：先写同目录临时文件并 Flush 到磁盘，再替换目标。
/// 为什么必须这样做：Agent 与 EncService 是两个进程，EncService 每秒轮询
/// policy.txt；如果它正好读到“写了一半”的文件，轻则报语法错，重则把策略
/// 解析成空根目录（= 关掉盒子）。临时文件+替换让读方永远看到旧版或新版。
/// </summary>
internal static class AtomicFile
{
    /// <summary>全项目统一的 UTF-8（无 BOM）。EncService 的 EncDecodeText 也接受 BOM，但无 BOM 更干净。</summary>
    public static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>原子写入字节。</summary>
    public static void WriteBytes(string path, byte[] bytes)
    {
        var directory = Path.GetDirectoryName(path);

        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var temp = path + ".tmp-" + Guid.NewGuid().ToString("N");

        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                // Flush(true) 要求数据落盘后替换，避免掉电后留下空文件。
                stream.Flush(flushToDisk: true);
            }

            Replace(temp, path);
        }
        finally
        {
            if (File.Exists(temp))
            {
                try
                {
                    File.Delete(temp);
                }
                catch (IOException)
                {
                    // 临时文件清理失败不影响结果。
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    /// <summary>原子写入 UTF-8 无 BOM 文本。</summary>
    public static void WriteText(string path, string text) => WriteBytes(path, Utf8NoBom.GetBytes(text));

    /// <summary>
    /// 原子写入 UTF-8 <b>带 BOM</b> 文本（policy.txt 用）：Windows PowerShell 5.1 的
    /// Get-Content 无编码参数时按 ANSI 解码无 BOM UTF-8，中文注释/路径会乱码；
    /// EncService 的 EncDecodeText 明确接受 BOM，因此策略文件用 BOM 最稳。
    /// </summary>
    public static void WriteTextBom(string path, string text)
    {
        var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true);
        WriteBytes(path, encoding.GetPreamble().Concat(encoding.GetBytes(text)).ToArray());
    }

    /// <summary>
    /// 把损坏的 JSON 文件备份到 <c>&lt;name&gt;.corrupt-&lt;时间戳&gt;</c>，返回备份路径。
    /// 需求是“不静默丢数据”：宁可多一个坏文件，也不能覆盖掉用户配置。
    /// </summary>
    public static string? BackupCorruptFile(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        var backup = path + ".corrupt-" + DateTime.Now.ToString("yyyyMMdd-HHmmss-fff", System.Globalization.CultureInfo.InvariantCulture);

        try
        {
            File.Move(path, backup);
            return backup;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            try
            {
                File.Copy(path, backup, overwrite: false);
                return backup;
            }
            catch (Exception copyException) when (copyException is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }
    }

    private static void Replace(string temp, string path)
    {
        if (!File.Exists(path))
        {
            File.Move(temp, path);
            return;
        }

        try
        {
            // File.Replace 在 NTFS 上是“换名”操作，读方要么看到旧内容要么看到新内容。
            File.Replace(temp, path, destinationBackupFileName: null, ignoreMetadataErrors: true);
        }
        catch (Exception exception) when (exception is PlatformNotSupportedException or IOException)
        {
            // 跨卷/文件系统不支持 FILE_RENAME 语义时退化为覆盖移动。
            File.Move(temp, path, overwrite: true);
        }
    }
}
