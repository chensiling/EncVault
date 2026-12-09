using System.Windows;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using EncClicent.ViewModels;

namespace EncClicent;

/// <summary>
/// 主窗口（2026-11-15 需求：登录后只有脱密申请 / 进程白名单申请两页）。
/// 只负责窗口级事情：首次加载、Toast 动画、关闭时锁定盒子；业务状态在
/// <see cref="MainViewModel"/> 与各页面 ViewModel 里。
/// </summary>
public partial class MainWindow : Window
{
    private readonly AppState _state;
    private readonly DispatcherTimer _toastTimer;
    private bool _initialized;

    public MainWindow(MainViewModel viewModel, AppState state)
    {
        InitializeComponent();
        Infrastructure.WindowChrome.EnableRoundedCorners(this);
        Infrastructure.WindowChrome.ApplyNativeFrame(this);

        Vm = viewModel;
        _state = state;
        DataContext = viewModel;

        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2.8) };
        _toastTimer.Tick += (_, _) => HideToast();

        Vm.ToastRequested += ShowToast;

        Loaded += OnLoaded;
        Closed += OnClosed;
        Closing += OnClosing;
    }

    /// <summary>主窗口 ViewModel。</summary>
    public MainViewModel Vm { get; }

    /// <summary>窗口内容根元素（截图模式直接渲染它，不需要 Show 窗口）。</summary>
    public FrameworkElement RootContent => RootGrid;

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;

        try
        {
            await Vm.InitializeAsync();
        }
        catch (Exception exception)
        {
            Vm.ShowToast("初始化失败：" + exception.Message);
        }
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        Vm.ToastRequested -= ShowToast;
        _toastTimer.Stop();
    }

    /// <summary>
    /// 关闭主窗口 = 客户端退出：先让 Agent 停用保护（锁定盒子，停止密钥服务），
    /// 最多等 2~3 秒；失败只写客户端日志，绝不让窗口关不掉。
    /// App.OnExit 还会再兜底一次（生命周期协调器幂等）。
    /// </summary>
    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        try
        {
            var ok = _state.Protection.DeactivateBlocking(
                EncClicent.Services.ProtectionLifecycle.DeactivationTimeout,
                out var message);

            if (!ok)
            {
                EncClicent.Infrastructure.ClientLog.WriteProtection("MainWindow.Closing：盒子锁定未确认：" + message);
            }
        }
        catch
        {
            // 关闭窗口不能因为保护停用失败而失败。
        }
    }


    private void MinimizeButton_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState.Minimized;

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();

    private void ShowToast(string message)
    {
        ToastText.Text = message;
        ToastBorder.Visibility = Visibility.Visible;
        ToastBorder.BeginAnimation(
            OpacityProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(160))
            {
                EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut },
            });

        _toastTimer.Stop();
        _toastTimer.Start();
    }

    private void HideToast()
    {
        _toastTimer.Stop();

        var fade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(240));
        fade.Completed += (_, _) => ToastBorder.Visibility = Visibility.Collapsed;
        ToastBorder.BeginAnimation(OpacityProperty, fade);
    }
}
