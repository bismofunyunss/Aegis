using System.Diagnostics;

namespace Aegis.App.Ipc;

internal sealed class VaultProcessManager
{
    private Process? _vaultProcess;

    public bool IsRunning =>
        _vaultProcess is { HasExited: false };

    public void Start()
    {
        if (_vaultProcess is { HasExited: false })
            return;

        var startInfo = new ProcessStartInfo
        {
            FileName = "Aegis.Core.exe", // your separate process
            Arguments = "",
            UseShellExecute = false,
            CreateNoWindow = false,
            WindowStyle = ProcessWindowStyle.Normal,
            RedirectStandardInput = false,
            RedirectStandardOutput = false,
            RedirectStandardError = false
        };

        _vaultProcess = Process.Start(startInfo);
    }

    public void Stop()
    {
        try
        {
            if (_vaultProcess is { HasExited: false })
            {
                _vaultProcess.Kill(true);
                _vaultProcess.Dispose();
                _vaultProcess = null;
            }
        }
        catch
        {
            /* log if needed */
        }
    }
}