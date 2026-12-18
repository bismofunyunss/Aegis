using System.Security.Cryptography;

namespace Aegis.App.Session;

public sealed class SessionKey : IDisposable
{
    private const int KeySize = 32;

    private readonly Lock _lock = new();

    private bool _disposed;

    private byte[]? _key;

    public SessionKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != KeySize)
            throw new ArgumentException(
                "Invalid session key.",
                nameof(key));

        _key = new byte[KeySize];

        Buffer.BlockCopy(
            key,
            0,
            _key,
            0,
            KeySize);
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed)
                return;

            _disposed = true;

            var key =
                _key;

            _key = null;

            if (key is not null)
                CryptographicOperations.ZeroMemory(
                    key);
        }

        GC.SuppressFinalize(this);
    }

    public byte[] Export()
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(
                _disposed,
                this);

            var key = _key!;

            var copy =
                new byte[key.Length];

            Buffer.BlockCopy(
                key,
                0,
                copy,
                0,
                key.Length);

            return copy;
        }
    }
}