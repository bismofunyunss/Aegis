using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Aegis.App.Security;

public delegate void ReadOnlyCharSpanAction(ReadOnlySpan<char> characters);

public sealed class SecureCharBuffer : IDisposable
{
    private static readonly Encoding Utf8 =
        new UTF8Encoding(false, true);

    private char[] _characters = [];
    private bool _disposed;
    private int _length;

    public SecureCharBuffer()
    {
    }

    public SecureCharBuffer(ReadOnlySpan<char> characters)
    {
        Set(characters);
    }

    private int Length
    {
        get
        {
            ThrowIfDisposed();
            return _length;
        }
    }

    public bool IsEmpty => Length == 0;

    public void Dispose()
    {
        if (_disposed)
            return;

        ClearArray();

        _length = 0;
        _disposed = true;

        Changed = null;

        GC.SuppressFinalize(this);
    }

    public event EventHandler? Changed;

    public static SecureCharBuffer FromUtf8(
        ReadOnlySpan<byte> bytes)
    {
        var result = new SecureCharBuffer();

        var temporary = new char[Utf8.GetCharCount(bytes)];

        try
        {
            var written = Utf8.GetChars(
                bytes,
                temporary.AsSpan());

            result.Set(temporary.AsSpan(0, written));

            return result;
        }
        catch
        {
            result.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.AsBytes(temporary.AsSpan()));
        }
    }

    private void Set(ReadOnlySpan<char> characters)
    {
        ThrowIfDisposed();

        if (characters.Length == 0)
        {
            Clear();
            return;
        }

        var replacement =
            new char[characters.Length];

        characters.CopyTo(replacement);

        ClearArray();

        _characters = replacement;
        _length = replacement.Length;

        Changed?.Invoke(this, EventArgs.Empty);
    }

    private void Clear()
    {
        ThrowIfDisposed();

        if (_length == 0)
            return;

        ClearArray();

        _length = 0;

        Changed?.Invoke(this, EventArgs.Empty);
    }

    public byte[] ToUtf8Bytes()
    {
        ThrowIfDisposed();

        var byteCount = Utf8.GetByteCount(
            _characters.AsSpan(0, _length));

        var result = new byte[byteCount];

        try
        {
            Utf8.GetBytes(
                _characters.AsSpan(0, _length),
                result.AsSpan());

            return result;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(result);
            throw;
        }
    }

    public void SetFromUtf8(ReadOnlySpan<byte> bytes)
    {
        ThrowIfDisposed();

        var temporary =
            new char[Utf8.GetCharCount(bytes)];

        try
        {
            var written = Utf8.GetChars(
                bytes,
                temporary.AsSpan());

            Set(temporary.AsSpan(0, written));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.AsBytes(temporary.AsSpan()));
        }
    }

    public void WithCharacters(ReadOnlyCharSpanAction action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfDisposed();

        action(_characters.AsSpan(0, _length));
    }

    private void ClearArray()
    {
        if (_characters.Length > 0)
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.AsBytes(_characters.AsSpan()));

        _characters = [];
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(
            _disposed,
            this);
    }
}