using System.Windows;
using EncClicent.ViewModels;

namespace EncClicent;

/// <summary>
/// 登录窗口：只负责把 ViewModel 接到界面、在关闭时释放轮询定时器。
/// 登录成功后的窗口切换由 <see cref="App"/> 统一调度。
/// </summary>
public partial class LoginWindow : Window
{
    private readonly LoginViewModel _viewModel;

    public LoginWindow(LoginViewModel viewModel)
    {
        InitializeComponent();
        Infrastructure.WindowChrome.EnableRoundedCorners(this);
        Infrastructure.WindowChrome.ApplyNativeFrame(this);

        _viewModel = viewModel;
        DataContext = viewModel;

        ContentRendered += async (_, _) => await _viewModel.StartAsync();
        Closed += (_, _) => _viewModel.Dispose();
    }

    /// <summary>窗口内容根元素（截图模式直接渲染它，不需要 Show 窗口）。</summary>
    public FrameworkElement RootContent => RootGrid;


    private void MinimizeButton_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState.Minimized;

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
}
