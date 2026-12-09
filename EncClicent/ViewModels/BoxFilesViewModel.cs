using System.Collections.ObjectModel;
using System.IO;
using EncClicent.Contracts.Models;
using EncClicent.Infrastructure;
using EncClicent.Services;

namespace EncClicent.ViewModels;

/// <summary>
/// 盒子文件页：只展示服务端下发到盒子的文件及其权限。
/// 本地文件托管功能已删除，页面不再显示本地追踪文件。
/// </summary>
public sealed class BoxFilesViewModel : PageViewModel
{
    private int _serverCount;

    public BoxFilesViewModel()
    {
        Files = new ObservableCollection<BoxFileItem>();
    }

    public override string Key => "box-files";

    public ObservableCollection<BoxFileItem> Files { get; }

    public int FileCount => Files.Count;

    /// <summary>是否有文件（空状态提示用）。</summary>
    public bool HasFiles => Files.Count > 0;

    public int ServerCount
    {
        get => _serverCount;
        private set => SetProperty(ref _serverCount, value);
    }

    public void Apply(DashboardSnapshot snapshot)
    {
        Files.Clear();

        var disconnected = snapshot.Server.IsConfigured && !snapshot.Server.IsOnline;

        foreach (var serverFile in snapshot.Server.Files)
        {
            if (string.IsNullOrWhiteSpace(serverFile.TargetPath) ||
                !string.Equals(serverFile.State, "delivered", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            //
            // 服务端配置时只显示真实存在的文件，避免追踪残影。
            //
            if (snapshot.Server.IsConfigured && !File.Exists(serverFile.TargetPath))
            {
                continue;
            }

            Files.Add(new BoxFileItem(
                serverFile,
                serverFile.PlainSize,
                disconnected));
        }

        var ordered = Files
            .OrderBy(file => file.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        Files.Clear();

        foreach (var file in ordered)
        {
            Files.Add(file);
        }

        ServerCount = Files.Count;

        OnPropertyChanged(nameof(FileCount), nameof(HasFiles), nameof(ServerCount));
    }

}

/// <summary>盒子文件列表行（只来自服务端下发）。</summary>
public sealed class BoxFileItem
{
    private const int PermissionRead = 1;
    private const int PermissionWrite = 2;
    private const int PermissionDelete = 4;
    private const int PermissionRename = 8;

    public BoxFileItem(
        ServerFileView serverFile,
        long size,
        bool disconnected)
    {
        Path = serverFile.TargetPath;
        Size = size > 0 ? size : serverFile.PlainSize;
        ServerFileId = serverFile.ServerFileId;
        Mask = serverFile.Mask;
        IsDisconnected = disconnected;

        Source = "服务器下发";
        StateText = "密文";

        CanRead = (Mask & PermissionRead) != 0;
        CanWrite = (Mask & PermissionWrite) != 0;
        CanDelete = (Mask & PermissionDelete) != 0;
        CanRename = (Mask & PermissionRename) != 0;

        Permissions = new List<BoxFilePermission>
        {
            new("读", CanRead),
            new("写", CanWrite),
            new("删除", CanDelete),
            new("改名", CanRename),
        };

        PermissionText = string.Join("  ", Permissions.Select(item =>
            item.Allowed ? item.Label + " ✓" : item.Label + " ✕"));
    }

    public string Path { get; }

    public long Size { get; }

    /// <summary>服务器已配置但连接失败：整行用浅红背景提示数据可能已锁盒。</summary>
    public bool IsDisconnected { get; }

    public string ServerFileId { get; }

    public int Mask { get; }

    public string Source { get; }

    public string StateText { get; }

    public string PermissionText { get; }

    /// <summary>服务器下发文件的四项权限。</summary>
    public List<BoxFilePermission> Permissions { get; } = new();

    public bool CanRead { get; }

    public bool CanWrite { get; }

    public bool CanDelete { get; }

    public bool CanRename { get; }

    public string SizeText => Size <= 0 ? "—" : $"{Size:N0} B";

    /// <summary>行内详情：只显示服务端文件 ID，权限由右侧徽标表达。</summary>
    public string DetailText => ServerFileId;
}

/// <summary>单个权限徽标：Label + 是否允许（UI 用绿色/红色背景表示）。</summary>
public sealed class BoxFilePermission
{
    public BoxFilePermission(string label, bool allowed)
    {
        Label = label;
        Allowed = allowed;
    }

    public string Label { get; }

    public bool Allowed { get; }
}