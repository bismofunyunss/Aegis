using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using Aegis.App.Vault.VaultEntry;

namespace Aegis.App.Controls;

public sealed unsafe partial class SecureEditHost : HwndHost
{
    private const int WS_CHILD = 0x40000000;
    private const int WS_VISIBLE = 0x10000000;
    private const int WS_TABSTOP = 0x00010000;
    private const int WS_CLIPSIBLINGS = 0x04000000;

    private const uint WM_NCCREATE = 0x0081;
    private const uint WM_NCDESTROY = 0x0082;
    private const uint WM_PAINT = 0x000F;
    private const uint WM_ERASEBKGND = 0x0014;
    private const uint WM_SETFOCUS = 0x0007;
    private const uint WM_KILLFOCUS = 0x0008;
    private const uint WM_CHAR = 0x0102;
    private const uint WM_KEYDOWN = 0x0100;
    private const uint WM_LBUTTONDOWN = 0x0201;
    private const uint WM_SIZE = 0x0005;
    private const uint WM_GETDLGCODE = 0x0087;

    private const int GWLP_USERDATA = -21;

    private const int VK_BACK = 0x08;
    private const int VK_DELETE = 0x2E;
    private const int VK_LEFT = 0x25;
    private const int VK_RIGHT = 0x27;
    private const int VK_HOME = 0x24;
    private const int VK_END = 0x23;
    private const int VK_SHIFT = 0x10;
    private const int VK_CONTROL = 0x11;
    private const int VK_A = 0x41;
    private const int VK_TAB = 0x09;

    private const int DLGC_WANTARROWS = 0x0001;
    private const int DLGC_WANTCHARS = 0x0080;

    private const uint ETO_OPAQUE = 0x0002;
    private const uint ETO_CLIPPED = 0x0004;

    private const int DEFAULT_GUI_FONT = 17;

    private const int Padding = 8;
    private const int CaretHeight = 18;

    private const uint BackgroundColor = 0x00202020;
    private const uint ForegroundColor = 0x00FFFFFF;
    private const uint SelectionColor = 0x00A06030;

    private const string WindowClass = "Aegis.SecureEditHost";

    private static readonly Lock RegistrationLock = new();
    private static bool _registered;

    private static readonly WndProcDelegate WindowProc =
        StaticWindowProcedure;

    private static readonly IntPtr ModuleHandle =
        GetModuleHandleW(IntPtr.Zero);

    // ============================================================
    // DEPENDENCY PROPERTY
    // ============================================================

    public static readonly DependencyProperty EntryProperty =
        DependencyProperty.Register(
            nameof(Entry),
            typeof(SecureVaultEntry),
            typeof(SecureEditHost),
            new PropertyMetadata(null, OnEntryChanged));

    private int _anchor;

    // Plaintext exists only in this unmanaged buffer
    // while the control is displaying/editing the password.
    private char* _buffer;
    private int _capacity;

    private int _caret;

    private bool _disposed;

    private SecureVaultEntry? _entry;

    private IntPtr _hwnd;
    private int _length;
    private int _scrollX;
    private GCHandle _selfHandle;
    private bool _updatingEntry;

    // ============================================================
    // CONSTRUCTOR
    // ============================================================

    public SecureEditHost()
    {
        Focusable = true;
        ClipToBounds = true;

        EnsureWindowClass();
    }

    public SecureVaultEntry? Entry
    {
        get => (SecureVaultEntry?)GetValue(EntryProperty);
        set => SetValue(EntryProperty, value);
    }

    // ============================================================
    // TEXT EDITING
    // ============================================================

    private int SelectionStart =>
        Math.Min(_caret, _anchor);

    private int SelectionLength =>
        Math.Abs(_caret - _anchor);

    private static void OnEntryChanged(
        DependencyObject d,
        DependencyPropertyChangedEventArgs e)
    {
        var control = (SecureEditHost)d;

        control._entry = (SecureVaultEntry?)e.NewValue;

        control.LoadEntry();
    }

    // ============================================================
    // WINDOW CLASS REGISTRATION
    // ============================================================

    private static void EnsureWindowClass()
    {
        lock (RegistrationLock)
        {
            if (_registered)
                return;

            var className =
                stackalloc char[WindowClass.Length + 1];

            for (var i = 0; i < WindowClass.Length; i++)
                className[i] = WindowClass[i];

            className[WindowClass.Length] = '\0';

            var wc = new WNDCLASSEX
            {
                cbSize = (uint)sizeof(WNDCLASSEX),
                style = 0,
                lpfnWndProc =
                    Marshal.GetFunctionPointerForDelegate(WindowProc),
                cbClsExtra = 0,
                cbWndExtra = 0,
                hInstance = ModuleHandle,
                hIcon = IntPtr.Zero,
                hCursor = LoadCursorW(
                    IntPtr.Zero,
                    new IntPtr(32513)),
                hbrBackground = IntPtr.Zero,
                lpszMenuName = IntPtr.Zero,
                lpszClassName = (IntPtr)className,
                hIconSm = IntPtr.Zero
            };

            if (RegisterClassExW(ref wc) == 0)
            {
                var error = Marshal.GetLastWin32Error();

                // ERROR_CLASS_ALREADY_EXISTS
                if (error != 1410)
                    throw new Win32Exception(error);
            }

            _registered = true;
        }
    }

    // ============================================================
    // HWND HOSTING
    // ============================================================

    protected override HandleRef BuildWindowCore(
        HandleRef hwndParent)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        _selfHandle = GCHandle.Alloc(this);

        var className =
            stackalloc char[WindowClass.Length + 1];

        for (var i = 0; i < WindowClass.Length; i++)
            className[i] = WindowClass[i];

        className[WindowClass.Length] = '\0';

        _hwnd = CreateWindowExW(
            0,
            (IntPtr)className,
            IntPtr.Zero,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_CLIPSIBLINGS,
            0,
            0,
            Math.Max(1, (int)ActualWidth),
            Math.Max(1, (int)ActualHeight),
            hwndParent.Handle,
            IntPtr.Zero,
            ModuleHandle,
            GCHandle.ToIntPtr(_selfHandle));

        if (_hwnd == IntPtr.Zero)
        {
            var error = Marshal.GetLastWin32Error();

            if (_selfHandle.IsAllocated)
                _selfHandle.Free();

            throw new Win32Exception(error);
        }

        LoadEntry();

        return new HandleRef(this, _hwnd);
    }

    protected override void DestroyWindowCore(HandleRef hwnd)
    {
        if (hwnd.Handle != IntPtr.Zero)
            DestroyWindow(hwnd.Handle);

        _hwnd = IntPtr.Zero;

        if (_selfHandle.IsAllocated)
            _selfHandle.Free();

        ReleaseBuffer();
    }

    protected override void OnWindowPositionChanged(
        Rect rcBoundingBox)
    {
        base.OnWindowPositionChanged(rcBoundingBox);

        if (_hwnd == IntPtr.Zero)
            return;

        SetWindowPos(
            _hwnd,
            IntPtr.Zero,
            0,
            0,
            Math.Max(1, (int)rcBoundingBox.Width),
            Math.Max(1, (int)rcBoundingBox.Height),
            0x0004 | 0x0010);

        InvalidateRect(_hwnd, IntPtr.Zero, true);

        UpdateCaret();
    }

    // ============================================================
    // WINDOW PROCEDURE
    // ============================================================

    private static IntPtr StaticWindowProcedure(
        IntPtr hwnd,
        uint message,
        IntPtr wParam,
        IntPtr lParam)
    {
        if (message == WM_NCCREATE)
        {
            var create = *(CREATESTRUCT*)lParam;

            SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                create.lpCreateParams);
        }

        var handle =
            GetWindowLongPtrW(hwnd, GWLP_USERDATA);

        if (handle == IntPtr.Zero || GCHandle.FromIntPtr(handle).Target is not SecureEditHost instance)
            return DefWindowProcW(
                hwnd, message, wParam, lParam);

        try
        {
            return instance.WindowProcedure(
                hwnd, message, wParam, lParam);
        }
        catch
        {
            // Never allow a managed exception to cross
            // the native window procedure boundary.
            return DefWindowProcW(
                hwnd, message, wParam, lParam);
        }
    }

    private IntPtr WindowProcedure(
        IntPtr hwnd,
        uint message,
        IntPtr wParam,
        IntPtr lParam)
    {
        switch (message)
        {
            case WM_GETDLGCODE:
                return new IntPtr(
                    DLGC_WANTARROWS | DLGC_WANTCHARS);

            case WM_ERASEBKGND:
                return new IntPtr(1);

            case WM_PAINT:
                Paint(hwnd);
                return IntPtr.Zero;

            case WM_SIZE:
                InvalidateRect(hwnd, IntPtr.Zero, true);
                UpdateCaret();
                return IntPtr.Zero;

            case WM_SETFOCUS:
                CreateCaret(hwnd, IntPtr.Zero, 1, CaretHeight);
                ShowCaret(hwnd);
                UpdateCaret();
                InvalidateRect(hwnd, IntPtr.Zero, false);
                return IntPtr.Zero;

            case WM_KILLFOCUS:
                DestroyCaret();
                return IntPtr.Zero;

            case WM_CHAR:
                HandleCharacter((char)wParam.ToInt32());
                return IntPtr.Zero;

            case WM_KEYDOWN:
                HandleKey(wParam.ToInt32());
                return IntPtr.Zero;

            case WM_LBUTTONDOWN:
                SetFocus(hwnd);
                HandleMouse(lParam);
                return IntPtr.Zero;

            case WM_NCDESTROY:
                SetWindowLongPtrW(
                    hwnd,
                    GWLP_USERDATA,
                    IntPtr.Zero);
                break;
        }

        return DefWindowProcW(
            hwnd, message, wParam, lParam);
    }

    // ============================================================
    // ENTRY LOADING
    // ============================================================

    private void LoadEntry()
    {
        if (_disposed || _hwnd == IntPtr.Zero)
            return;

        if (_entry is null)
        {
            ClearBuffer();
            return;
        }

        _entry.WithPassword(ReplaceBuffer);

        _caret = _length;
        _anchor = _caret;
        _scrollX = 0;

        UpdateCaret();

        InvalidateRect(_hwnd, IntPtr.Zero, true);
    }

    // ============================================================
    // UNMANAGED BUFFER
    // ============================================================

    private void ReplaceBuffer(ReadOnlySpan<char> value)
    {
        EnsureCapacity(value.Length);

        if (_capacity > 0)
        {
            new Span<char>(_buffer, _capacity).Clear();

            value.CopyTo(
                new Span<char>(_buffer, _capacity));
        }

        _length = value.Length;

        if (_length < _capacity)
            _buffer[_length] = '\0';
    }

    private void EnsureCapacity(int required)
    {
        if (required <= _capacity)
            return;

        var newCapacity = Math.Max(
            64,
            Math.Max(required, _capacity * 2));

        var replacement =
            (char*)Marshal.AllocHGlobal(
                checked(newCapacity * sizeof(char)));

        new Span<char>(replacement, newCapacity).Clear();

        if (_buffer != null)
        {
            new ReadOnlySpan<char>(_buffer, _length)
                .CopyTo(
                    new Span<char>(replacement, newCapacity));

            ZeroAndFree(_buffer, _capacity);
        }

        _buffer = replacement;
        _capacity = newCapacity;
    }

    private void ClearBuffer()
    {
        ReleaseBuffer();

        _caret = 0;
        _anchor = 0;
        _scrollX = 0;

        if (_hwnd != IntPtr.Zero)
            InvalidateRect(_hwnd, IntPtr.Zero, true);
    }

    private static void ZeroAndFree(
        char* pointer,
        int capacity)
    {
        if (pointer == null)
            return;

        CryptographicOperations.ZeroMemory(
            new Span<byte>(
                pointer,
                checked(capacity * sizeof(char))));

        Marshal.FreeHGlobal((IntPtr)pointer);
    }

    private void ReleaseBuffer()
    {
        if (_buffer != null)
        {
            ZeroAndFree(_buffer, _capacity);

            _buffer = null;
        }

        _capacity = 0;
        _length = 0;
    }

    // ============================================================
    // MODEL SYNCHRONIZATION
    // ============================================================

    private void Commit()
    {
        if (_entry is null)
            return;

        _updatingEntry = true;

        try
        {
            _entry.SetPassword(
                new ReadOnlySpan<char>(_buffer, _length));
        }
        finally
        {
            _updatingEntry = false;
        }

        if (_hwnd != IntPtr.Zero)
        {
            InvalidateRect(_hwnd, IntPtr.Zero, false);
            UpdateCaret();
        }
    }

    private void DeleteSelection()
    {
        var start = SelectionStart;
        var count = SelectionLength;

        if (count == 0)
            return;

        var remaining = _length - start - count;

        new Span<char>(
            _buffer + start + count,
            remaining).CopyTo(
            new Span<char>(
                _buffer + start,
                remaining));

        CryptographicOperations.ZeroMemory(
            new Span<byte>(
                _buffer + _length - count,
                count * sizeof(char)));

        _length -= count;
        _caret = start;
        _anchor = start;
    }

    private void InsertCharacter(char value)
    {
        DeleteSelection();

        EnsureCapacity(_length + 1);

        var remaining = _length - _caret;

        new Span<char>(
            _buffer + _caret,
            remaining).CopyTo(
            new Span<char>(
                _buffer + _caret + 1,
                remaining));

        _buffer[_caret] = value;

        _length++;
        _caret++;
        _anchor = _caret;

        Commit();
    }

    private void HandleCharacter(char value)
    {
        if (value < 0x20 || char.IsControl(value))
            return;

        InsertCharacter(value);
    }

    private void HandleKey(int key)
    {
        var shift = GetKeyState(VK_SHIFT) < 0;
        var control = GetKeyState(VK_CONTROL) < 0;

        if (control && key == VK_A)
        {
            _anchor = 0;
            _caret = _length;

            UpdateCaret();
            InvalidateRect(_hwnd, IntPtr.Zero, false);
            return;
        }

        switch (key)
        {
            case VK_LEFT:
                MoveCaret(
                    SelectionLength > 0 && !shift
                        ? SelectionStart
                        : Math.Max(0, _caret - 1),
                    shift);
                break;

            case VK_RIGHT:
                MoveCaret(
                    SelectionLength > 0 && !shift
                        ? SelectionStart + SelectionLength
                        : Math.Min(_length, _caret + 1),
                    shift);
                break;

            case VK_HOME:
                MoveCaret(0, shift);
                break;

            case VK_END:
                MoveCaret(_length, shift);
                break;

            case VK_BACK:
                if (SelectionLength > 0)
                {
                    DeleteSelection();
                }
                else if (_caret > 0)
                {
                    _anchor = _caret - 1;
                    DeleteSelection();
                }

                Commit();
                break;

            case VK_DELETE:
                if (SelectionLength > 0)
                {
                    DeleteSelection();
                }
                else if (_caret < _length)
                {
                    _anchor = _caret + 1;
                    DeleteSelection();
                }

                Commit();
                break;
        }
    }

    private void MoveCaret(int position, bool extend)
    {
        if (!extend)
            _anchor = position;

        _caret = position;

        UpdateCaret();

        InvalidateRect(_hwnd, IntPtr.Zero, false);
    }

    // ============================================================
    // MOUSE
    // ============================================================

    private void HandleMouse(IntPtr lParam)
    {
        int x = unchecked((short)(
            lParam.ToInt64() & 0xFFFF));

        var target = 0;

        for (var i = 0; i <= _length; i++)
        {
            var width = GetTextWidth(0, i);

            if (Padding + width - _scrollX >= x)
            {
                target = i;
                break;
            }

            target = i;
        }

        var shift = GetKeyState(VK_SHIFT) < 0;

        MoveCaret(target, shift);
    }

    // ============================================================
    // GDI RENDERING
    // ============================================================

    private void Paint(IntPtr hwnd)
    {
        PAINTSTRUCT ps = default;

        var hdc = BeginPaint(hwnd, ref ps);

        if (hdc == IntPtr.Zero)
            return;

        var brush = IntPtr.Zero;
        var oldFont = IntPtr.Zero;

        try
        {
            if (!GetClientRect(hwnd, out var rect))
                return;

            var width = rect.right - rect.left;
            var height = rect.bottom - rect.top;

            if (width <= 0 || height <= 0)
                return;

            brush = CreateSolidBrush(BackgroundColor);

            if (brush != IntPtr.Zero)
                FillRect(hdc, ref rect, brush);

            var font = GetStockObject(DEFAULT_GUI_FONT);

            if (font != IntPtr.Zero)
                oldFont = SelectObject(hdc, font);

            SetBkMode(hdc, 1);
            SetTextColor(hdc, ForegroundColor);

            TEXTMETRIC metrics = default;

            if (!GetTextMetricsW(hdc, ref metrics))
                return;

            var y = (height - metrics.tmHeight) / 2;

            var clip = rect;

            // Draw the actual password directly from
            // unmanaged memory. No managed string is created.
            if (_buffer != null && _length > 0)
                ExtTextOutW(
                    hdc,
                    Padding - _scrollX,
                    y,
                    ETO_CLIPPED,
                    ref clip,
                    (IntPtr)_buffer,
                    (uint)_length,
                    IntPtr.Zero);

            // Draw selection over the text.
            if (SelectionLength > 0 && _buffer != null)
            {
                var start = SelectionStart;
                var count = SelectionLength;

                var left = Padding +
                    GetTextWidthWithDc(hdc, 0, start) - _scrollX;

                var selectionWidth =
                    GetTextWidthWithDc(hdc, start, count);

                RECT selection = new()
                {
                    left = left,
                    top = 0,
                    right = left + selectionWidth,
                    bottom = height
                };

                SetTextColor(hdc, ForegroundColor);
                SetBkColor(hdc, SelectionColor);

                ExtTextOutW(
                    hdc,
                    left,
                    y,
                    ETO_OPAQUE | ETO_CLIPPED,
                    ref selection,
                    (IntPtr)(_buffer + start),
                    (uint)count,
                    IntPtr.Zero);
            }

            UpdateCaret();
        }
        finally
        {
            if (oldFont != IntPtr.Zero)
                SelectObject(hdc, oldFont);

            if (brush != IntPtr.Zero)
                DeleteObject(brush);

            EndPaint(hwnd, ref ps);
        }
    }

    // ============================================================
    // TEXT MEASUREMENT
    // ============================================================

    private int GetTextWidth(int start, int count)
    {
        if (count <= 0 ||
            _buffer == null ||
            _hwnd == IntPtr.Zero)
            return 0;

        var hdc = GetDC(_hwnd);

        if (hdc == IntPtr.Zero)
            return 0;

        try
        {
            return GetTextWidthWithDc(hdc, start, count);
        }
        finally
        {
            ReleaseDC(_hwnd, hdc);
        }
    }

    private int GetTextWidthWithDc(
        IntPtr hdc,
        int start,
        int count)
    {
        if (count <= 0 || _buffer == null)
            return 0;

        var font = GetStockObject(DEFAULT_GUI_FONT);
        var oldFont = SelectObject(hdc, font);

        try
        {
            if (!GetTextExtentPoint32W(
                    hdc,
                    (IntPtr)(_buffer + start),
                    count,
                    out var size))
                return 0;

            return size.cx;
        }
        finally
        {
            if (oldFont != IntPtr.Zero)
                SelectObject(hdc, oldFont);
        }
    }

    // ============================================================
    // CARET
    // ============================================================

    private void UpdateCaret()
    {
        if (_hwnd == IntPtr.Zero)
            return;

        if (!GetClientRect(_hwnd, out var rect))
            return;

        var available = Math.Max(
            1,
            rect.right - Padding * 2);

        var caretWidth = GetTextWidth(0, _caret);

        if (caretWidth - _scrollX > available)
            _scrollX = caretWidth - available;

        if (caretWidth - _scrollX < 0)
            _scrollX = caretWidth;

        SetCaretPos(
            Padding + caretWidth - _scrollX,
            Math.Max(1, (rect.bottom - CaretHeight) / 2));
    }

    // ============================================================
    // KEYBOARD ACCELERATION
    // ============================================================

    protected override bool TranslateAcceleratorCore(
        ref MSG msg,
        ModifierKeys modifiers)
    {
        switch (msg.message)
        {
            case (int)WM_CHAR:
                HandleCharacter((char)msg.wParam.ToInt32());
                return true;

            case (int)WM_KEYDOWN:
            {
                var key = msg.wParam.ToInt32();

                if (key == VK_TAB)
                    return false;

                if (key == VK_BACK ||
                    key == VK_DELETE ||
                    key == VK_LEFT ||
                    key == VK_RIGHT ||
                    key == VK_HOME ||
                    key == VK_END ||
                    (GetKeyState(VK_CONTROL) < 0 && key == VK_A))
                {
                    HandleKey(key);
                    return true;
                }

                break;
            }
        }

        return false;
    }

    // ============================================================
    // DISPOSAL
    // ============================================================

    protected override void Dispose(bool disposing)
    {
        if (!_disposed)
        {
            _disposed = true;

            if (_hwnd == IntPtr.Zero)
                ReleaseBuffer();
        }

        base.Dispose(disposing);
    }

    // ============================================================
    // WINDOWS LIBRARY IMPORTS
    // ============================================================

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW")]
    private static partial IntPtr GetModuleHandleW(IntPtr name);

    [LibraryImport(
        "user32.dll",
        EntryPoint = "RegisterClassExW",
        SetLastError = true)]
    private static partial ushort RegisterClassExW(
        ref WNDCLASSEX wc);

    [LibraryImport(
        "user32.dll",
        EntryPoint = "CreateWindowExW",
        SetLastError = true)]
    private static partial IntPtr CreateWindowExW(
        int exStyle,
        IntPtr className,
        IntPtr windowName,
        int style,
        int x,
        int y,
        int width,
        int height,
        IntPtr parent,
        IntPtr menu,
        IntPtr instance,
        IntPtr parameter);

    [LibraryImport("user32.dll", EntryPoint = "DestroyWindow")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(IntPtr hwnd);

    [LibraryImport("user32.dll", EntryPoint = "DefWindowProcW")]
    private static partial IntPtr DefWindowProcW(
        IntPtr hwnd,
        uint message,
        IntPtr wParam,
        IntPtr lParam);

    [LibraryImport(
        "user32.dll",
        EntryPoint = "SetWindowLongPtrW")]
    private static partial IntPtr SetWindowLongPtrW(
        IntPtr hwnd,
        int index,
        IntPtr value);

    [LibraryImport(
        "user32.dll",
        EntryPoint = "GetWindowLongPtrW")]
    private static partial IntPtr GetWindowLongPtrW(
        IntPtr hwnd,
        int index);

    [LibraryImport("user32.dll", EntryPoint = "LoadCursorW")]
    private static partial IntPtr LoadCursorW(
        IntPtr instance,
        IntPtr cursor);

    [LibraryImport("user32.dll", EntryPoint = "SetWindowPos")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(
        IntPtr hwnd,
        IntPtr insertAfter,
        int x,
        int y,
        int width,
        int height,
        uint flags);

    [LibraryImport("user32.dll", EntryPoint = "InvalidateRect")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InvalidateRect(
        IntPtr hwnd,
        IntPtr rect,
        [MarshalAs(UnmanagedType.Bool)] bool erase);

    [LibraryImport("user32.dll", EntryPoint = "SetFocus")]
    private static partial IntPtr SetFocus(IntPtr hwnd);

    [LibraryImport("user32.dll", EntryPoint = "GetKeyState")]
    private static partial short GetKeyState(int key);

    [LibraryImport("user32.dll", EntryPoint = "GetClientRect")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetClientRect(
        IntPtr hwnd,
        out RECT rect);

    [LibraryImport("user32.dll", EntryPoint = "GetDC")]
    private static partial IntPtr GetDC(IntPtr hwnd);

    [LibraryImport("user32.dll", EntryPoint = "ReleaseDC")]
    private static partial int ReleaseDC(
        IntPtr hwnd,
        IntPtr hdc);

    [LibraryImport("user32.dll", EntryPoint = "BeginPaint")]
    private static partial IntPtr BeginPaint(
        IntPtr hwnd,
        ref PAINTSTRUCT ps);

    [LibraryImport("user32.dll", EntryPoint = "EndPaint")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EndPaint(
        IntPtr hwnd,
        ref PAINTSTRUCT ps);

    [LibraryImport("user32.dll", EntryPoint = "CreateCaret")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateCaret(
        IntPtr hwnd,
        IntPtr bitmap,
        int width,
        int height);

    [LibraryImport("user32.dll", EntryPoint = "ShowCaret")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowCaret(IntPtr hwnd);

    [LibraryImport("user32.dll", EntryPoint = "DestroyCaret")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyCaret();

    [LibraryImport("user32.dll", EntryPoint = "SetCaretPos")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetCaretPos(int x, int y);

    // ============================================================
    // GDI LIBRARY IMPORTS
    // ============================================================

    [LibraryImport("gdi32.dll", EntryPoint = "CreateSolidBrush")]
    private static partial IntPtr CreateSolidBrush(uint color);

    [LibraryImport("gdi32.dll", EntryPoint = "DeleteObject")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(IntPtr obj);

    [LibraryImport("user32.dll", EntryPoint = "FillRect")]
    private static partial int FillRect(
        IntPtr hdc,
        ref RECT rect,
        IntPtr brush);

    [LibraryImport("gdi32.dll", EntryPoint = "GetStockObject")]
    private static partial IntPtr GetStockObject(int index);

    [LibraryImport("gdi32.dll", EntryPoint = "SelectObject")]
    private static partial IntPtr SelectObject(
        IntPtr hdc,
        IntPtr obj);

    [LibraryImport("gdi32.dll", EntryPoint = "SetTextColor")]
    private static partial uint SetTextColor(
        IntPtr hdc,
        uint color);

    [LibraryImport("gdi32.dll", EntryPoint = "SetBkMode")]
    private static partial int SetBkMode(
        IntPtr hdc,
        int mode);

    [LibraryImport("gdi32.dll", EntryPoint = "SetBkColor")]
    private static partial uint SetBkColor(
        IntPtr hdc,
        uint color);

    [LibraryImport("gdi32.dll", EntryPoint = "GetTextMetricsW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTextMetricsW(
        IntPtr hdc,
        ref TEXTMETRIC metrics);

    [LibraryImport("gdi32.dll", EntryPoint = "GetTextExtentPoint32W")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTextExtentPoint32W(
        IntPtr hdc,
        IntPtr text,
        int count,
        out SIZE size);

    [LibraryImport("gdi32.dll", EntryPoint = "ExtTextOutW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ExtTextOutW(
        IntPtr hdc,
        int x,
        int y,
        uint options,
        ref RECT rect,
        IntPtr text,
        uint count,
        IntPtr spacing);

    // ============================================================
    // WIN32 STRUCTURES
    // ============================================================

    private delegate IntPtr WndProcDelegate(
        IntPtr hwnd,
        uint message,
        IntPtr wParam,
        IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct WNDCLASSEX
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public IntPtr lpszMenuName;
        public IntPtr lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CREATESTRUCT
    {
        public IntPtr lpCreateParams;
        public IntPtr hInstance;
        public IntPtr hMenu;
        public IntPtr hwndParent;
        public int cy;
        public int cx;
        public int y;
        public int x;
        public int style;
        public IntPtr lpszName;
        public IntPtr lpszClass;
        public uint dwExStyle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int left;
        public int top;
        public int right;
        public int bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIZE
    {
        public int cx;
        public int cy;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PAINTSTRUCT
    {
        public IntPtr hdc;
        public int fErase;
        public RECT rcPaint;
        public int fRestore;
        public int fIncUpdate;
        public fixed byte rgbReserved[32];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TEXTMETRIC
    {
        public int tmHeight;
        public int tmAscent;
        public int tmDescent;
        public int tmInternalLeading;
        public int tmExternalLeading;
        public int tmAveCharWidth;
        public int tmMaxCharWidth;
        public int tmWeight;
        public int tmOverhang;
        public int tmDigitizedAspectX;
        public int tmDigitizedAspectY;
        public char tmFirstChar;
        public char tmLastChar;
        public char tmDefaultChar;
        public char tmBreakChar;
        public byte tmItalic;
        public byte tmUnderlined;
        public byte tmStruckOut;
        public byte tmPitchAndFamily;
        public byte tmCharSet;
    }
}