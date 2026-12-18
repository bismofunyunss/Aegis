using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using static Aegis.App.Vault.SecureCharBuffer;

namespace Aegis.App.Vault.VaultEntry;

public sealed class SecureVaultEntry : INotifyPropertyChanged, IDisposable
{
    private static readonly UTF8Encoding StrictUtf8 =
        new(false, true);

    private readonly SecureCharBuffer _account = new();
    private readonly SecureCharBuffer _email = new();
    private readonly SecureCharBuffer _notes = new();
    private readonly SecureCharBuffer _password = new();
    private readonly SecureCharBuffer _username = new();

    private bool _disposed;

    // ============================================================
    // FIELD LENGTHS
    // ============================================================

    public int AccountLength => GetLength(_account);
    public int UsernameLength => GetLength(_username);
    public int EmailLength => GetLength(_email);
    public int PasswordLength => GetLength(_password);
    public int NotesLength => GetLength(_notes);

    public bool HasPassword => PasswordLength > 0;
    public bool HasNotes => NotesLength > 0;

    // ============================================================
    // DISPOSE
    // ============================================================

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;

        _account.Dispose();
        _username.Dispose();
        _email.Dispose();
        _password.Dispose();
        _notes.Dispose();

        PropertyChanged = null;

        GC.SuppressFinalize(this);
    }

    // ============================================================
    // NOTIFICATIONS
    // ============================================================

    public event PropertyChangedEventHandler? PropertyChanged;

    // ============================================================
    // ACCOUNT
    // ============================================================

    public void SetAccount(ReadOnlySpan<char> value)
    {
        SetField(_account, value, nameof(AccountLength));
    }

    public void SetAccount(ReadOnlySpan<byte> plaintext)
    {
        SetFromUtf8(_account, plaintext, nameof(AccountLength));
    }

    public int CopyAccountTo(Span<char> destination)
    {
        ThrowIfDisposed();
        return _account.CopyTo(destination);
    }

    public byte[] GetAccountBytes()
    {
        return GetUtf8Bytes(_account);
    }

    public void WithAccount(ReadOnlyCharSpanAction action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfDisposed();
        _account.WithReadOnlySpan(action);
    }

    // ============================================================
    // USERNAME
    // ============================================================

    public void SetUsername(ReadOnlySpan<char> value)
    {
        SetField(_username, value, nameof(UsernameLength));
    }

    public void SetUsername(ReadOnlySpan<byte> plaintext)
    {
        SetFromUtf8(_username, plaintext, nameof(UsernameLength));
    }

    public int CopyUsernameTo(Span<char> destination)
    {
        ThrowIfDisposed();
        return _username.CopyTo(destination);
    }

    public byte[] GetUsernameBytes()
    {
        return GetUtf8Bytes(_username);
    }

    public void WithUsername(ReadOnlyCharSpanAction action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfDisposed();
        _username.WithReadOnlySpan(action);
    }

    // ============================================================
    // EMAIL
    // ============================================================

    public void SetEmail(ReadOnlySpan<char> value)
    {
        SetField(_email, value, nameof(EmailLength));
    }

    public void SetEmail(ReadOnlySpan<byte> plaintext)
    {
        SetFromUtf8(_email, plaintext, nameof(EmailLength));
    }

    public int CopyEmailTo(Span<char> destination)
    {
        ThrowIfDisposed();
        return _email.CopyTo(destination);
    }

    public byte[] GetEmailBytes()
    {
        return GetUtf8Bytes(_email);
    }

    public void WithEmail(ReadOnlyCharSpanAction action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfDisposed();
        _email.WithReadOnlySpan(action);
    }

    // ============================================================
    // PASSWORD
    // ============================================================

    public void SetPassword(ReadOnlySpan<char> value)
    {
        SetField(_password, value, nameof(PasswordLength));
        OnPropertyChanged(nameof(HasPassword));
    }

    public void SetPassword(ReadOnlySpan<byte> plaintext)
    {
        SetFromUtf8(_password, plaintext, nameof(PasswordLength));
        OnPropertyChanged(nameof(HasPassword));
    }

    public int CopyPasswordTo(Span<char> destination)
    {
        ThrowIfDisposed();
        return _password.CopyTo(destination);
    }

    public byte[] GetPasswordBytes()
    {
        return GetUtf8Bytes(_password);
    }


    public void WithPassword(ReadOnlyCharSpanAction action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfDisposed();

        _password.WithReadOnlySpan(action);
    }


    // ============================================================
    // NOTES
    // ============================================================

    public void SetNotes(ReadOnlySpan<char> value)
    {
        SetField(_notes, value, nameof(NotesLength));
        OnPropertyChanged(nameof(HasNotes));
    }

    public void SetNotes(ReadOnlySpan<byte> plaintext)
    {
        SetFromUtf8(_notes, plaintext, nameof(NotesLength));
        OnPropertyChanged(nameof(HasNotes));
    }

    public int CopyNotesTo(Span<char> destination)
    {
        ThrowIfDisposed();
        return _notes.CopyTo(destination);
    }

    public byte[] GetNotesBytes()
    {
        return GetUtf8Bytes(_notes);
    }

    public void WithNotes(ReadOnlyCharSpanAction action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfDisposed();
        _notes.WithReadOnlySpan(action);
    }

    // ============================================================
    // CLEAR
    // ============================================================

    public void ClearSensitive()
    {
        ThrowIfDisposed();

        _account.Clear();
        _username.Clear();
        _email.Clear();
        _password.Clear();
        _notes.Clear();

        OnPropertyChanged(nameof(AccountLength));
        OnPropertyChanged(nameof(UsernameLength));
        OnPropertyChanged(nameof(EmailLength));
        OnPropertyChanged(nameof(PasswordLength));
        OnPropertyChanged(nameof(NotesLength));
        OnPropertyChanged(nameof(HasPassword));
        OnPropertyChanged(nameof(HasNotes));

        VaultState.IsDirty = true;
    }

    // ============================================================
    // HELPERS
    // ============================================================

    private int GetLength(SecureCharBuffer buffer)
    {
        ThrowIfDisposed();
        return buffer.Length;
    }

    private void SetField(
        SecureCharBuffer buffer,
        ReadOnlySpan<char> value,
        string propertyName)
    {
        ThrowIfDisposed();

        buffer.Set(value);

        OnPropertyChanged(propertyName);
        VaultState.IsDirty = true;
    }

    private void SetFromUtf8(
        SecureCharBuffer buffer,
        ReadOnlySpan<byte> plaintext,
        string propertyName)
    {
        ThrowIfDisposed();

        var charCount = StrictUtf8.GetCharCount(plaintext);
        var temporary = new char[charCount];

        try
        {
            StrictUtf8.GetChars(plaintext, temporary);

            buffer.Set(temporary);

            OnPropertyChanged(propertyName);
            VaultState.IsDirty = true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.AsBytes(temporary.AsSpan()));
        }
    }

    private byte[] GetUtf8Bytes(SecureCharBuffer buffer)
    {
        ThrowIfDisposed();

        var charCount = buffer.Length;
        var temporary = new char[charCount];

        try
        {
            var copied = buffer.CopyTo(temporary);

            if (copied != charCount)
                throw new InvalidOperationException(
                    "The secure buffer length changed during copying.");

            var byteCount = StrictUtf8.GetByteCount(temporary);
            var result = new byte[byteCount];

            StrictUtf8.GetBytes(temporary, result);

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.AsBytes(temporary.AsSpan()));
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    private void OnPropertyChanged(
        [CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(
            this,
            new PropertyChangedEventArgs(propertyName));
    }
}