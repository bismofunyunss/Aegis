using System.Security.Cryptography;

namespace Aegis.App.Vault;

public sealed class RamCryptoSession : IDisposable
{
    private readonly Lock _sync = new();
    private bool _disposed;

    private SecureBuffer? _key;

    public RamCryptoSession(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != 32)
            throw new ArgumentException(
                "RamCryptoSession requires a 256-bit key.",
                nameof(key));

        // SecureBuffer takes ownership and clears the source.
        _key = new SecureBuffer(key);
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;

            _disposed = true;

            _key?.Dispose();
            _key = null;
        }

        GC.SuppressFinalize(this);
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            const int nonceSize = 12;
            const int tagSize = 16;

            Span<byte> key = stackalloc byte[32];

            var nonce =
                RandomNumberGenerator.GetBytes(nonceSize);

            var result =
                new byte[checked(
                    nonceSize +
                    plaintext.Length +
                    tagSize)];

            try
            {
                _key!.CopyTo(key);

                nonce.CopyTo(result, 0);

                var ciphertext =
                    result.AsSpan(
                        nonceSize,
                        plaintext.Length);

                var tag =
                    result.AsSpan(
                        nonceSize + plaintext.Length,
                        tagSize);

                using var aes = new AesGcm(
                    key,
                    tagSize);

                aes.Encrypt(
                    nonce,
                    plaintext,
                    ciphertext,
                    tag);

                return result;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(result);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(nonce);
            }
        }
    }

    public byte[] Decrypt(ReadOnlySpan<byte> encrypted)
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            const int nonceSize = 12;
            const int tagSize = 16;
            const int minimumSize = nonceSize + tagSize;

            if (encrypted.Length < minimumSize)
                throw new CryptographicException(
                    "Invalid encrypted data.");

            var nonce =
                encrypted[..nonceSize];

            var ciphertext =
                encrypted[nonceSize..^tagSize];

            var tag =
                encrypted[^tagSize..];

            var plaintext =
                new byte[ciphertext.Length];

            Span<byte> key = stackalloc byte[32];

            try
            {
                _key!.CopyTo(key);

                using var aes = new AesGcm(
                    key,
                    tagSize);

                aes.Decrypt(
                    nonce,
                    ciphertext,
                    tag,
                    plaintext);

                return plaintext;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(
            _disposed,
            this);
    }
}