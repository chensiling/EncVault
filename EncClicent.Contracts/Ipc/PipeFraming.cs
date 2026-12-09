using System.Buffers.Binary;

namespace EncClicent.Contracts.Ipc;

/// <summary>
/// 命名管道上的帧格式：4 字节小端长度 + UTF-8 JSON 负载。
/// 不用换行分隔，是因为 JSON 字符串里合法地可以出现换行（转义后仍是一行，
/// 但不同库的写法不保证），长度前缀没有这类歧义，也天然支持二进制扩展。
/// </summary>
public static class PipeFraming
{
    private const int HeaderBytes = 4;

    /// <summary>写一帧。</summary>
    public static async Task WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        var header = new byte[HeaderBytes];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);

        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// 读一帧；对端正常关闭时返回 null。长度非法（0 或超过上限）抛
    /// <see cref="AgentException"/>，不尝试猜测。
    /// </summary>
    public static async Task<byte[]?> ReadFrameAsync(Stream stream, int maxBytes, CancellationToken cancellationToken)
    {
        var header = new byte[HeaderBytes];
        var read = await ReadAtLeastAsync(stream, header, allowEndOfStream: true, cancellationToken).ConfigureAwait(false);

        if (!read)
        {
            return null;
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);

        if (length <= 0 || length > maxBytes)
        {
            throw new AgentException($"管道帧长度非法：{length}", "protocol_error");
        }

        var payload = new byte[length];
        await ReadExactlyAsync(stream, payload, cancellationToken).ConfigureAwait(false);
        return payload;
    }

    private static async Task ReadExactlyAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        var offset = 0;

        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);

            if (read == 0)
            {
                throw new AgentException("管道在读取完整帧之前关闭", "protocol_error");
            }

            offset += read;
        }
    }

    /// <summary>读满 header；对端在读到任何字节前关闭返回 false，读到一半关闭抛异常。</summary>
    private static async Task<bool> ReadAtLeastAsync(Stream stream, byte[] buffer, bool allowEndOfStream, CancellationToken cancellationToken)
    {
        var offset = 0;

        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);

            if (read == 0)
            {
                if (offset == 0 && allowEndOfStream)
                {
                    return false;
                }

                throw new AgentException("管道在帧头中途关闭", "protocol_error");
            }

            offset += read;
        }

        return true;
    }
}
