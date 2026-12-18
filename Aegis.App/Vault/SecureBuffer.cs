using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Aegis.App.Vault;

public sealed unsafe class SecureBuffer : IDisposable
{
    private readonly int _length;
    private readonly Lock _sync = new();
    private bool _disposed;

    private bool _locked;

    private IntPtr _ptr;

    public SecureBuffer(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        _length = data.Length;

        try
        {
            if (_length == 0)
                return;

            _ptr = Marshal.AllocHGlobal(_length);

            Marshal.Copy(
                data,
                0,
                _ptr,
                _length);

            _locked = SecureMemoryNative.VirtualLock(
                _ptr,
                new UIntPtr((uint)_length));

            if (_locked)
                return;

            var error = Marshal.GetLastWin32Error();

            throw new Win32Exception(
                error,
                "Unable to lock secure buffer memory.");
        }
        catch
        {
            ReleaseMemory();
            throw;
        }
        finally
        {
            // Ownership transfers to this SecureBuffer.
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public int Length
    {
        get
        {
            lock (_sync)
            {
                ThrowIfDisposed();
                return _length;
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;

            _disposed = true;

            ReleaseMemory();
        }

        GC.SuppressFinalize(this);
    }

    /// <summary>
    ///     Creates a managed copy of the protected contents.
    ///     The caller is responsible for clearing the returned array.
    /// </summary>
    public byte[] ToArrayCopy()
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            if (_length == 0)
                return [];

            var copy = new byte[_length];

            Marshal.Copy(
                _ptr,
                copy,
                0,
                _length);

            return copy;
        }
    }

    /// <summary>
    ///     Copies the protected contents into caller-provided memory.
    /// </summary>
    public void CopyTo(Span<byte> destination)
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            if (destination.Length < _length)
                throw new ArgumentException(
                    "Destination buffer is too small.",
                    nameof(destination));

            if (_length == 0)
                return;

            var source = new ReadOnlySpan<byte>(
                (void*)_ptr,
                _length);

            source.CopyTo(destination);
        }
    }

    /// <summary>
    ///     Clears the protected contents without releasing the allocation.
    /// </summary>
    public void Clear()
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            if (_length == 0)
                return;

            CryptographicOperations.ZeroMemory(
                new Span<byte>(
                    (void*)_ptr,
                    _length));
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(
            _disposed,
            this);
    }

    private void ReleaseMemory()
    {
        if (_ptr == IntPtr.Zero)
            return;

        // Clear memory before releasing the allocation.
        CryptographicOperations.ZeroMemory(
            new Span<byte>(
                (void*)_ptr,
                _length));

        if (_locked)
            // Even if unlocking fails, still release the allocation.
            SecureMemoryNative.VirtualUnlock(
                _ptr,
                new UIntPtr((uint)_length));

        Marshal.FreeHGlobal(_ptr);

        _ptr = IntPtr.Zero;
        _locked = false;
    }

    ~SecureBuffer()
    {
        lock (_sync)
        {
            if (_disposed)
                return;

            _disposed = true;

            ReleaseMemory();
        }
    }
}

internal static partial class SecureMemoryNative
{
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool VirtualLock(
        IntPtr lpAddress,
        UIntPtr dwSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool VirtualUnlock(
        IntPtr lpAddress,
        UIntPtr dwSize);
}