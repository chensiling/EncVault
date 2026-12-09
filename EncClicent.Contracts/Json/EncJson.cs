using System.Text.Json;
using System.Text.Json.Serialization;

namespace EncClicent.Contracts.Json;

/// <summary>
/// 全客户端统一的 JSON 设置。管道、状态文件、审计文件都走这一份配置，
/// 否则枚举的序列化形态（字符串 vs 数字）一改就会让旧状态文件读不出来。
/// </summary>
public static class EncJson
{
    /// <summary>紧凑格式（管道传输用）。</summary>
    public static JsonSerializerOptions Compact { get; } = Create(indented: false);

    /// <summary>缩进格式（落盘的状态/配置文件用，便于人工排查）。</summary>
    public static JsonSerializerOptions Pretty { get; } = Create(indented: true);

    private static JsonSerializerOptions Create(bool indented)
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            WriteIndented = indented,
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        };

        // 枚举一律写成 camelCase 字符串：审计和状态文件是长期数据，数字枚举
        // 一旦中间插入成员就会整体错位，字符串则不会。
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));

        return options;
    }
}
