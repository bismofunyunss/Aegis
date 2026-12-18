using System.Security;
using System.Windows;

namespace Aegis.App.Vault;

public sealed class VaultSessionManager : IDisposable
{
    private static VaultSessionManager? _instance;

    private static readonly Lock Sync = new();

    private readonly TimeSpan _timeout;
    private bool _disposed;

    private bool _locked;

    private RamCryptoSession? _ramSession;

    private Timer? _timer;

    private VaultSessionManager(TimeSpan timeout)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);

        _timeout = timeout;
    }

    public static VaultSessionManager Current
    {
        get
        {
            lock (Sync)
            {
                if (_instance is null ||
                    _instance._locked ||
                    _instance._disposed)
                    throw new SecurityException(
                        "Vault is locked.");

                return _instance;
            }
        }
    }

    public RamCryptoSession RamSession
    {
        get
        {
            lock (Sync)
            {
                if (_locked ||
                    _disposed ||
                    _ramSession is null)
                    throw new SecurityException(
                        "Vault is locked.");

                return _ramSession;
            }
        }
    }


    public void Dispose()
    {
        LockCore();

        lock (Sync)
        {
            if (_disposed)
                return;

            _disposed = true;

            _timer?.Dispose();
            _timer = null;

            _ramSession?.Dispose();
            _ramSession = null;

            if (ReferenceEquals(_instance, this)) _instance = null;
        }

        GC.SuppressFinalize(this);
    }

    public static void Unlock(
        RamCryptoSession session,
        TimeSpan timeout)
    {
        ArgumentNullException.ThrowIfNull(session);

        VaultSessionManager? oldInstance;

        lock (Sync)
        {
            oldInstance = _instance;

            var manager =
                new VaultSessionManager(timeout)
                {
                    _ramSession = session,
                    _locked = false,
                    _disposed = false
                };

            _instance = manager;

            manager.ResetTimer();
        }

        oldInstance?.Dispose();
    }

    public void Touch()
    {
        lock (Sync)
        {
            if (_locked || _disposed)
                return;

            ResetTimer();
        }
    }

    private void ResetTimer()
    {
        _timer?.Dispose();

        _timer = new Timer(
            TimerCallback,
            null,
            _timeout,
            Timeout.InfiniteTimeSpan);
    }

    private void TimerCallback(object? state)
    {
        RequestLock();
    }

    public void Lock()
    {
        RequestLock();
    }

    private void RequestLock()
    {
        if (Application.Current?.Dispatcher is { } dispatcher)
        {
            if (dispatcher.CheckAccess())
                LockCore();
            else
                _ = dispatcher.InvokeAsync(LockCore);
        }
        else
        {
            LockCore();
        }
    }


    private void LockCore()
    {
        bool ownsCurrentSession;

        lock (Sync)
        {
            if (_locked || _disposed)
                return;

            _locked = true;

            _timer?.Dispose();
            _timer = null;

            ownsCurrentSession =
                ReferenceEquals(
                    _instance,
                    this);
        }

        if (ownsCurrentSession)
        {
            foreach (var entry in VaultState.Items) entry.Dispose();

            VaultState.Items.Clear();
        }

        lock (Sync)
        {
            _ramSession?.Dispose();
            _ramSession = null;
        }
    }
}