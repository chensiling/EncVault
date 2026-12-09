using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace EncClicent.Infrastructure;

/// <summary>
/// 手写 MVVM 的最小基类：属性变更通知 + 可空引用类型友好的 SetProperty。
/// 本工程不引入任何第三方 MVVM 包（Constraint：零 NuGet 依赖）。
/// </summary>
public abstract class ObservableObject : INotifyPropertyChanged
{
    /// <summary>属性变更事件，WPF 绑定系统消费。</summary>
    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>抛出属性变更通知；调用方一律用 <see cref="SetProperty{T}"/> 的返回值判断。</summary>
    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    /// <summary>同时通知一个附加属性（例如由多个字段派生出来的显示文本）。</summary>
    protected void OnPropertyChanged(params string[] propertyNames)
    {
        foreach (var name in propertyNames)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }

    /// <summary>字段值变化时写入并通知；相等则返回 false，避免无谓的重排。</summary>
    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }
}
