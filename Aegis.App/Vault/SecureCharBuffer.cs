using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Aegis.App.Vault;

public sealed class SecureCharBuffer : IDisposable
{
    public delegate void ReadOnlyCharSpanAction(
        ReadOnlySpan<char> characters);

    private readonly Lock _sync = new();
    private int _byteLength;
    private bool _disposed;
    private int _length;
    private bool _locked;

    private IntPtr _ptr;

    public SecureCharBuffer()
    {
    }

    public SecureCharBuffer(ReadOnlySpan<char> value)
    {
        Set(value);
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

    public void Set(ReadOnlySpan<char> value)
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            if (value.IsEmpty)
            {
                ReleaseMemory();
                return;
            }

            var newByteLength = checked(
                value.Length * sizeof(char));

            var newPtr = IntPtr.Zero;
            var newLocked = false;

            try
            {
                newPtr = Marshal.AllocHGlobal(newByteLength);

                newLocked = SecureMemoryNative.VirtualLock(
                    newPtr,
                    new UIntPtr((uint)newByteLength));

                if (!newLocked)
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error(),
                        "Unable to lock secure character buffer memory.");

                unsafe
                {
                    fixed (char* source = value)
                    {
                        Buffer.MemoryCopy(
                            source,
                            (void*)newPtr,
                            newByteLength,
                            newByteLength);
                    }
                }

                ReleaseMemory();

                _ptr = newPtr;
                _length = value.Length;
                _byteLength = newByteLength;
                _locked = true;

                newPtr = IntPtr.Zero;
                newLocked = false;
            }
            finally
            {
                if (newPtr != IntPtr.Zero)
                {
                    unsafe
                    {
                        CryptographicOperations.ZeroMemory(
                            new Span<byte>(
                                (void*)newPtr,
                                newByteLength));
                    }

                    if (newLocked)
                        SecureMemoryNative.VirtualUnlock(
                            newPtr,
                            new UIntPtr((uint)newByteLength));

                    Marshal.FreeHGlobal(newPtr);
                }
            }
        }
    }

    public int CopyTo(Span<char> destination)
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            if (destination.Length < _length)
                throw new ArgumentException(
                    "Destination buffer is too small.",
                    nameof(destination));

            if (_length == 0)
                return 0;

            unsafe
            {
                var source = new ReadOnlySpan<char>(
                    (void*)_ptr,
                    _length);

                source.CopyTo(destination);
            }

            return _length;
        }
    }

    public void WithReadOnlySpan(
        ReadOnlyCharSpanAction action)
    {
        ArgumentNullException.ThrowIfNull(action);

        lock (_sync)
        {
            ThrowIfDisposed();

            if (_length == 0)
            {
                action([]);
                return;
            }

            unsafe
            {
                var span = new ReadOnlySpan<char>(
                    (void*)_ptr,
                    _length);

                action(span);
            }
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            ThrowIfDisposed();

            if (_ptr == IntPtr.Zero)
                return;

            unsafe
            {
                CryptographicOperations.ZeroMemory(
                    new Span<byte>(
                        (void*)_ptr,
                        _byteLength));
            }

            _length = 0;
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

        unsafe
        {
            CryptographicOperations.ZeroMemory(
                new Span<byte>(
                    (void*)_ptr,
                    _byteLength));
        }

        if (_locked)
            SecureMemoryNative.VirtualUnlock(
                _ptr,
                new UIntPtr((uint)_byteLength));

        Marshal.FreeHGlobal(_ptr);

        _ptr = IntPtr.Zero;
        _length = 0;
        _byteLength = 0;
        _locked = false;
    }

    ~SecureCharBuffer()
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