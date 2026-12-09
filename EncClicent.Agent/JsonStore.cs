using System.Text;
using System.Text.Json;
using EncClicent.Contracts.Json;

namespace EncClicent.Agent;

/// <summary>
/// 通用 JSON 落盘存储（配置、状态各一份）。统一走 Contracts 的
/// <see cref="EncJson.Pretty"/>：枚举写成字符串，长期状态文件不会因为
/// 中间插入枚举成员而整体错位。
///
/// 读取策略：文件损坏（JSON 语法错误）→ 备份为 .corrupt-* 后回默认值；
/// 读失败（被占用/无权限）→ 抛异常让 Agent 启动失败，而不是悄悄用默认值
/// 覆盖掉用户配置（那才是真的丢数据）。
/// </summary>
internal sealed class JsonStore<T>
    where T : class, new()
{
    private readonly string _path;
    private readonly AgentLog _log;
    private readonly string _label;

    public JsonStore(string path, AgentLog log, string label)
    {
        _path = path;
        _log = log;
        _label = label;
    }

    /// <summary>文件路径。</summary>
    public string FilePath => _path;

    /// <summary>是否存在。</summary>
    public bool Exists => File.Exists(_path);

    /// <summary>读取；文件缺失返回新实例，损坏则备份后返回新实例。</summary>
    public T Load()
    {
        if (!File.Exists(_path))
        {
            return new T();
        }

        string text;

        try
        {
            text = File.ReadAllText(_path, Encoding.UTF8);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new AgentException($"读取 {_label} 失败：{_path}（{exception.Message}）", "agent_error", exception);
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            _log.Warn($"{_label} 是空文件，按默认值处理：{_path}");
            return new T();
        }

        try
        {
            return JsonSerializer.Deserialize<T>(text, EncJson.Pretty) ?? new T();
        }
        catch (JsonException exception)
        {
            var backup = AtomicFile.BackupCorruptFile(_path);
            _log.Warn(
                $"{_label} 已损坏（{exception.Message}），已备份到 {backup ?? "(备份失败)"}，本次使用默认值。");
            return new T();
        }
        catch (NotSupportedException exception)
        {
            var backup = AtomicFile.BackupCorruptFile(_path);
            _log.Warn(
                $"{_label} 含不支持的字段（{exception.Message}），已备份到 {backup ?? "(备份失败)"}，本次使用默认值。");
            return new T();
        }
    }

    /// <summary>原子保存。失败抛 <see cref="AgentException"/>，由命令层转成失败回复。</summary>
    public void Save(T value)
    {
        try
        {
            AtomicFile.WriteBytes(_path, JsonSerializer.SerializeToUtf8Bytes(value, EncJson.Pretty));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new AgentException($"写入 {_label} 失败：{_path}（{exception.Message}）", "agent_error", exception);
        }
    }
}
