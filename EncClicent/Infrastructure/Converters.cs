using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using EncClicent.Contracts.Models;

namespace EncClicent.Infrastructure;

/// <summary>bool → Visibility；ConverterParameter="Invert" 反转。</summary>
public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var flag = value is true;
        if (string.Equals(parameter as string, "Invert", StringComparison.OrdinalIgnoreCase))
        {
            flag = !flag;
        }

        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is Visibility.Visible;
}

/// <summary>非空字符串 → Visible；参数 "Invert" 表示空字符串才显示（占位提示用）。</summary>
public sealed class StringToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var hasText = !string.IsNullOrWhiteSpace(value as string);
        if (string.Equals(parameter as string, "Invert", StringComparison.OrdinalIgnoreCase))
        {
            hasText = !hasText;
        }

        return hasText ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>int / long &gt; 0 → Visible（侧栏与顶栏的待办徽标）。</summary>
public sealed class CountToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var count = value switch
        {
            int i => i,
            long l => (int)Math.Min(int.MaxValue, l),
            _ => 0,
        };

        return count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>null → Collapsed（详情弹窗里可选字段的显示）；参数 "Invert" 反向。</summary>
public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var isNull = value is null;

        if (string.Equals(parameter as string, "Invert", StringComparison.OrdinalIgnoreCase))
        {
            isNull = !isNull;
        }

        return isNull ? Visibility.Collapsed : Visibility.Visible;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>bool → “是/否”文本。</summary>
public sealed class BoolToTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is true ? "是" : "否";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>时间 → 本地日期文本；null 显示“永久”。</summary>
public sealed class LocalDateConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not DateTimeOffset offset)
        {
            return "永久";
        }

        return offset.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>时间 → 本地“yyyy-MM-dd HH:mm:ss”。</summary>
public sealed class LocalDateTimeConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not DateTimeOffset offset)
        {
            return "—";
        }

        return offset.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>审计类别 → 该类别对应的矢量图标（从 Icons.xaml 资源里查找）。</summary>
public sealed class CategoryIconConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not AuditCategory category)
        {
            return null;
        }

        var key = DisplayText.CategoryIconKey(category);
        return System.Windows.Application.Current?.TryFindResource(key) as Geometry;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>
/// 契约枚举 → 中文文本。ConverterParameter 选枚举种类，例如 "ApprovalState"、
/// "Verdict"、"Scope"、"Source"、"InstallState"、"Category"、"ChainState"。
/// </summary>
public sealed class EnumTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var kind = parameter as string;

        return value switch
        {
            ApprovalState state when kind == "ApprovalState" => DisplayText.ApprovalStateText(state),
            AppVerdict verdict when kind == "Verdict" => DisplayText.Verdict(verdict),
            AccessScope scope when kind == "Scope" => DisplayText.Scope(scope),
            AppSource source when kind == "Source" => DisplayText.Source(source),
            AppInstallState install when kind == "InstallState" => DisplayText.InstallState(install),
            AuditCategory category when kind == "Category" => DisplayText.Category(category),
            AuditChainState chain when kind == "ChainState" => DisplayText.ChainState(chain),
            ServerMode mode when kind == "ServerMode" => DisplayText.ServerModeText(mode),
            PolicyApplyState apply when kind == "PolicyApplyState" => DisplayText.PolicyApplyStateText(apply),
            _ => value?.ToString() ?? "",
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>契约枚举 → 状态胶囊语义（success / warning / danger / info / neutral）。</summary>
public sealed class EnumPillConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var kind = parameter as string;

        return value switch
        {
            ApprovalState state when kind == "ApprovalState" => DisplayText.ApprovalStatePill(state),
            AppVerdict verdict when kind == "Verdict" => DisplayText.VerdictPill(verdict),
            AppInstallState install when kind == "InstallState" => DisplayText.InstallStatePill(install),
            AuditChainState chain when kind == "ChainState" => DisplayText.ChainStatePill(chain),
            PolicyApplyState apply when kind == "PolicyApplyState" => DisplayText.PolicyApplyStatePill(apply),
            _ => "neutral",
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>胶囊语义 → 对应颜色画刷（小圆点、数值颜色等）。</summary>
public sealed class PillBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var key = (value as string) switch
        {
            "success" => "SuccessBrush",
            "warning" => "WarningBrush",
            "danger" => "DangerBrush",
            "info" => "BrandBrush",
            _ => "TextTertiaryBrush",
        };

        return System.Windows.Application.Current?.TryFindResource(key) as Brush
               ?? Brushes.Gray;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>UTC 时间 → 本地相对时间（“3 分钟前”“2 小时前”）。</summary>
public sealed class RelativeTimeConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not DateTimeOffset offset)
        {
            return "—";
        }

        var delta = DateTimeOffset.UtcNow - offset;

        if (delta.TotalSeconds < 0)
        {
            return "刚刚";
        }

        if (delta.TotalSeconds < 60)
        {
            return "刚刚";
        }

        if (delta.TotalMinutes < 60)
        {
            return $"{(int)delta.TotalMinutes} 分钟前";
        }

        if (delta.TotalHours < 24)
        {
            return $"{(int)delta.TotalHours} 小时前";
        }

        if (delta.TotalDays < 30)
        {
            return $"{(int)delta.TotalDays} 天前";
        }

        return offset.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Binding.DoNothing;
}

/// <summary>表格高度跟随窗口高度，避免固定行数在大小窗口上过空或过挤。</summary>
public sealed class WindowHeightToTableHeightConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is double height && height > 0)
        {
            return Math.Max(180, Math.Min(420, height * 0.32));
        }

        return 234;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}