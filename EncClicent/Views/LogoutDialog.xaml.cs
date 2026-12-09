using System.Windows;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;

namespace EncClicent.Views;

/// <summary>退出登录确认框；使用与主界面一致的卡片、按钮和配色，不弹系统 MessageBox。</summary>
public partial class LogoutDialog : Window
{
    private LogoutDialog(string title, string message)
    {
        InitializeComponent();
        TitleText.Text = title;
        MessageText.Text = message;
    }

    public static bool Show(Window? owner, string title, string message)
    {
        var dialog = new LogoutDialog(title, message);

        if (owner is not null && owner.IsVisible)
        {
            dialog.Owner = owner;
        }

        return dialog.ShowDialog() == true;
    }

    private void Confirm_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    private void Dialog_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.LeftButton != MouseButtonState.Pressed)
        {
            return;
        }

        // Let buttons behave as buttons; the rest of the card (title, message,
        // empty padding) drags the whole dialog.
        if (FindAncestor<ButtonBase>(e.OriginalSource as DependencyObject) is not null)
        {
            return;
        }

        try
        {
            DragMove();
        }
        catch (InvalidOperationException)
        {
            // DragMove can race with a mouse release; nothing to do.
        }

        e.Handled = true;
    }

    private void Dialog_MouseMove(object sender, MouseEventArgs e)
    {
        // Mouse.OverrideCursor is used because a child TextBlock does not
        // reliably inherit the parent Border's Cursor in WPF.
        Mouse.OverrideCursor =
            FindAncestor<ButtonBase>(e.OriginalSource as DependencyObject) is not null
                ? Cursors.Hand
                : Cursors.SizeAll;
    }

    private void Dialog_MouseLeave(object sender, MouseEventArgs e)
    {
        Mouse.OverrideCursor = null;
    }

    private void Dialog_Closed(object? sender, EventArgs e)
    {
        Mouse.OverrideCursor = null;
    }

    private static T? FindAncestor<T>(DependencyObject? current) where T : DependencyObject
    {
        while (current is not null)
        {
            if (current is T match)
            {
                return match;
            }

            current = VisualTreeHelper.GetParent(current);
        }

        return null;
    }
}
