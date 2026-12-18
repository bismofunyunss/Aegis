using Aegis.App.Core;

namespace Aegis.App.Ipc;

public static class AppServices
{
    public static IpcClient IpcClient { get; } = new();

    public static VaultClientService Core { get; } = new(IpcClient);
}