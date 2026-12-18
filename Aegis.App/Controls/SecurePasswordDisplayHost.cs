using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using Aegis.App.Vault.VaultEntry;

namespace Aegis.App.Controls;

public sealed unsafe partial class SecurePasswordDisplayHost : HwndHost
{
    private const int WS_CHILD = 0x40000000;
    private const int WS_VISIBLE = 0x10000000;

    private const uint WM_PAINT = 0x000F;
    private const uint WM_LBUTTONUP = 0x0202;

    private const int WM_SETCURSOR = 0x0020;

    private const int SS_NOTIFY = 0x0100;

    private const int TA_LEFT = 0;
    private const int TA_BASELINE = 24;

    private const int TRANSPARENT = 1;

    private const int ButtonWidth = 44;
    private const int TextPadding = 4;

    private const uint SubclassId = 1;

    private const int DEFAULT_GUI_FONT = 17;

    private static readonly SubclassProc SubclassCallback =
        WindowProc;

    private SecureVaultEntry? _entry;

    private IntPtr _hwnd;

    private bool _passwordVisible;
    private GCHandle _selfHandle;

    public SecurePasswordDisplayHost()
    {
        Focusable = false;

        DataContextChanged += OnDataContextChanged;
    }

    private static T? FindVisualParent<T>(
        DependencyObject child)
        where T : DependencyObject
    {
        var current = child;

        while (current is not null)
        {
            if (current is T result)
                return result;

            current = VisualTreeHelper.GetParent(current);
        }

        return null;
    }

    // ============================================================
    // WPF HOSTING
    // ============================================================

    protected override HandleRef BuildWindowCore(
        HandleRef hwndParent)
    {
        _hwnd = CreateWindowExW(
            0,
            "STATIC",
            IntPtr.Zero,
            WS_CHILD | WS_VISIBLE | SS_NOTIFY,
            0,
            0,
            1,
            1,
            hwndParent.Handle,
            IntPtr.Zero,
            IntPtr.Zero,
            IntPtr.Zero);

        if (_hwnd == IntPtr.Zero)
            throw new Win32Exception(
                Marshal.GetLastWin32Error());

        _selfHandle = GCHandle.Alloc(this);

        if (!SetWindowSubclass(
                _hwnd,
                SubclassCallback,
                SubclassId,
                (nuint)GCHandle.ToIntPtr(_selfHandle)))
        {
            _selfHandle.Free();

            DestroyWindow(_hwnd);
            _hwnd = IntPtr.Zero;

            throw new Win32Exception(
                Marshal.GetLastWin32Error());
        }

        InvalidateNative();

        return new HandleRef(this, _hwnd);
    }

    protected override void DestroyWindowCore(
        HandleRef hwnd)
    {
        if (_hwnd == IntPtr.Zero)
            return;

        RemoveWindowSubclass(
            _hwnd,
            SubclassCallback,
            SubclassId);

        DestroyWindow(_hwnd);

        _hwnd = IntPtr.Zero;

        if (_selfHandle.IsAllocated)
            _selfHandle.Free();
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
            (int)rcBoundingBox.X,
            (int)rcBoundingBox.Y,
            Math.Max(1, (int)rcBoundingBox.Width),
            Math.Max(1, (int)rcBoundingBox.Height),
            0x0004 | 0x0010);
    }

    // ============================================================
    // DATA CONTEXT
    // ============================================================

    private void OnDataContextChanged(
        object sender,
        DependencyPropertyChangedEventArgs e)
    {
        _entry?.PropertyChanged -= OnEntryPropertyChanged;

        _entry = e.NewValue as SecureVaultEntry;

        _passwordVisible = false;

        _entry?.PropertyChanged += OnEntryPropertyChanged;

        InvalidateNative();
    }

    private void OnEntryPropertyChanged(
        object? sender,
        PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null or
            nameof(SecureVaultEntry.PasswordLength))
            InvalidateNative();
    }

    private void InvalidateNative()
    {
        if (_hwnd != IntPtr.Zero)
            InvalidateRect(
                _hwnd,
                IntPtr.Zero,
                true);
    }

    // ============================================================
    // WINDOW SUBCLASS
    // ============================================================

    private static IntPtr WindowProc(
        IntPtr hwnd,
        uint message,
        nuint wParam,
        nint lParam,
        nuint subclassId,
        nuint referenceData)
    {
        var handle = GCHandle.FromIntPtr(
            (IntPtr)referenceData);

        if (handle.Target is not SecurePasswordDisplayHost host)
            return DefSubclassProc(
                hwnd,
                message,
                (IntPtr)wParam,
                lParam);

        switch (message)
        {
            case WM_PAINT:
                host.Paint(hwnd);
                return IntPtr.Zero;

            case WM_LBUTTONUP:
                host.HandleMouseUp(hwnd, lParam);
                return IntPtr.Zero;
        }

        return DefSubclassProc(
            hwnd,
            message,
            (IntPtr)wParam,
            lParam);
    }

    private void HandleMouseUp(
        IntPtr hwnd,
        nint lParam)
    {
        var x = (short)((long)lParam & 0xFFFF);

        if (!GetClientRect(hwnd, out var rect))
            return;

        // Eye button.
        if (x >= rect.Right - ButtonWidth)
        {
            _passwordVisible = !_passwordVisible;
            InvalidateNative();
            return;
        }

        // Clicking the password text area enters edit mode.
        var cell = FindVisualParent<DataGridCell>(this);

        if (cell is null)
            return;

        var grid = FindVisualParent<DataGrid>(cell);

        if (grid is null)
            return;

        // Defer the template replacement until the native
        // window message has finished processing.
        Dispatcher.BeginInvoke(
            DispatcherPriority.Input,
            new Action(() =>
            {
                if (!cell.IsLoaded || !grid.IsLoaded)
                    return;

                grid.CurrentCell = new DataGridCellInfo(
                    cell.DataContext,
                    cell.Column);

                Keyboard.ClearFocus();

                grid.BeginEdit();
            }));
    }

    // ============================================================
    // GDI PAINTING
    // ============================================================

    private void Paint(IntPtr hwnd)
    {
        var hdc = BeginPaint(
            hwnd,
            out var paint);

        if (hdc == IntPtr.Zero)
            return;

        try
        {
            if (!GetClientRect(hwnd, out var bounds))
                return;

            using var background = new GdiBrush(
                RGB(30, 30, 30));

            FillRect(
                hdc,
                ref bounds,
                background.Handle);

            var font = GetStockObject(DEFAULT_GUI_FONT);

            var oldFont = SelectObject(hdc, font);

            try
            {
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, RGB(245, 245, 245));
                SetTextAlign(hdc, TA_LEFT | TA_BASELINE);

                if (!GetTextMetricsW(hdc, out var metrics))
                    return;

                var baseline =
                    Math.Max(
                        metrics.tmAscent,
                        (bounds.Bottom - bounds.Top -
                         metrics.tmHeight) / 2 +
                        metrics.tmAscent);

                var textRight = bounds.Right - ButtonWidth;

                var saved = SaveDC(hdc);

                if (saved == 0)
                    return;

                try
                {
                    IntersectClipRect(
                        hdc,
                        0,
                        0,
                        Math.Max(0, textRight),
                        bounds.Bottom);

                    if (_entry is not null)
                        try
                        {
                            _entry.WithPassword(characters => DrawCharacters(
                                hdc,
                                characters,
                                TextPadding,
                                baseline));
                        }
                        catch (ObjectDisposedException)
                        {
                            // Entry was disposed while the control
                            // was being detached.
                        }
                }
                finally
                {
                    RestoreDC(hdc, saved);
                }

                DrawPasswordButton(
                    hdc,
                    bounds);
            }
            finally
            {
                SelectObject(hdc, oldFont);
            }
        }
        finally
        {
            EndPaint(
                hwnd,
                ref paint);
        }
    }

    private void DrawCharacters(
        IntPtr hdc,
        ReadOnlySpan<char> characters,
        int x,
        int baseline)
    {
        if (characters.IsEmpty)
            return;

        if (_passwordVisible)
        {
            fixed (char* pointer = characters)
            {
                ExtTextOutW(
                    hdc,
                    x,
                    baseline,
                    0,
                    IntPtr.Zero,
                    pointer,
                    (uint)characters.Length,
                    IntPtr.Zero);
            }

            return;
        }

        // Masked characters are not secret, so use a small
        // stack buffer rather than allocating a managed string.

        const int MaskCapacity = 128;

        Span<char> mask = stackalloc char[MaskCapacity];
        mask.Fill('•');

        fixed (char* pointer = mask)
        {
            var remaining = characters.Length;
            var offset = 0;

            while (remaining > 0)
            {
                var count = Math.Min(
                    remaining,
                    MaskCapacity);

                if (!GetTextExtentPoint32W(
                        hdc,
                        pointer,
                        count,
                        out var size))
                    break;

                ExtTextOutW(
                    hdc,
                    x,
                    baseline,
                    0,
                    IntPtr.Zero,
                    pointer,
                    (uint)count,
                    IntPtr.Zero);

                x += size.cx;
                offset += count;
                remaining -= count;
            }
        }
    }

    // ============================================================
    // EYE BUTTON
    // ============================================================

    private void DrawPasswordButton(
        IntPtr hdc,
        RECT bounds)
    {
        var left = bounds.Right - ButtonWidth;

        var button = bounds with { Left = left };

        using var brush = new GdiBrush(RGB(30, 30, 30));

        FillRect(hdc, ref button, brush.Handle);

        using var pen = new GdiPen(1, RGB(190, 190, 190));

        var oldPen = SelectObject(hdc, pen.Handle);

        try
        {
            var centerX = left + ButtonWidth / 2;
            var centerY = (bounds.Bottom - bounds.Top) / 2;

            // Eye outline.
            Ellipse(
                hdc,
                centerX - 11,
                centerY - 6,
                centerX + 11,
                centerY + 6);

            // Pupil.
            Ellipse(
                hdc,
                centerX - 3,
                centerY - 3,
                centerX + 3,
                centerY + 3);

            // Slash when hidden.
            if (!_passwordVisible)
            {
                MoveToEx(
                    hdc,
                    centerX - 10,
                    centerY + 9,
                    IntPtr.Zero);

                LineTo(
                    hdc,
                    centerX + 10,
                    centerY - 9);
            }
        }
        finally
        {
            SelectObject(hdc, oldPen);
        }
    }

    // ============================================================
    // GDI HELPERS
    // ============================================================

    private static uint RGB(
        byte red,
        byte green,
        byte blue)
    {
        return (uint)(
            red |
            (green << 8) |
            (blue << 16));
    }

    // ============================================================
    // WIN32 IMPORTS
    // ============================================================

    [LibraryImport("user32.dll", EntryPoint = "CreateWindowExW",
        SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr CreateWindowExW(
        int exStyle, string className, IntPtr windowName,
        int style, int x, int y, int width, int height,
        IntPtr parent, IntPtr menu, IntPtr instance, IntPtr parameter);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(IntPtr hwnd);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(
        IntPtr hwnd, IntPtr insertAfter,
        int x, int y, int width, int height, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetClientRect(
        IntPtr hwnd, out RECT rect);

    [LibraryImport("user32.dll")]
    private static partial IntPtr BeginPaint(
        IntPtr hwnd, out PAINTSTRUCT paint);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EndPaint(
        IntPtr hwnd, ref PAINTSTRUCT paint);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InvalidateRect(
        IntPtr hwnd, IntPtr rect, [MarshalAs(UnmanagedType.Bool)] bool erase);

    [LibraryImport("comctl32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowSubclass(
        IntPtr hwnd, SubclassProc callback,
        nuint subclassId, nuint referenceData);

    [LibraryImport("comctl32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RemoveWindowSubclass(
        IntPtr hwnd, SubclassProc callback, nuint subclassId);

    [LibraryImport("comctl32.dll")]
    private static partial IntPtr DefSubclassProc(
        IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);

    [LibraryImport("gdi32.dll")]
    private static partial IntPtr GetStockObject(int objectType);

    [LibraryImport("gdi32.dll")]
    private static partial IntPtr SelectObject(IntPtr hdc, IntPtr obj);

    [LibraryImport("gdi32.dll")]
    private static partial int SaveDC(IntPtr hdc);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RestoreDC(IntPtr hdc, int saved);

    [LibraryImport("gdi32.dll")]
    private static partial int IntersectClipRect(
        IntPtr hdc, int left, int top, int right, int bottom);

    [LibraryImport("gdi32.dll")]
    private static partial int SetBkMode(IntPtr hdc, int mode);

    [LibraryImport("gdi32.dll")]
    private static partial uint SetTextColor(IntPtr hdc, uint color);

    [LibraryImport("gdi32.dll")]
    private static partial uint SetTextAlign(IntPtr hdc, uint align);

    [LibraryImport("gdi32.dll", EntryPoint = "GetTextMetricsW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTextMetricsW(
        IntPtr hdc, out TEXTMETRIC metrics);

    [LibraryImport("gdi32.dll", EntryPoint = "ExtTextOutW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ExtTextOutW(
        IntPtr hdc, int x, int y, uint options,
        IntPtr rect, char* text, uint count, IntPtr spacing);

    [LibraryImport("gdi32.dll", EntryPoint = "GetTextExtentPoint32W")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTextExtentPoint32W(
        IntPtr hdc, char* text, int count, out SIZE size);

    [LibraryImport("gdi32.dll")]
    private static partial IntPtr CreateSolidBrush(uint color);

    [LibraryImport("gdi32.dll")]
    private static partial IntPtr CreatePen(int style, int width, uint color);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(IntPtr obj);

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial int FillRect(
        IntPtr hdc,
        ref RECT rect,
        IntPtr brush);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Ellipse(
        IntPtr hdc, int left, int top, int right, int bottom);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool MoveToEx(
        IntPtr hdc,
        int x,
        int y,
        IntPtr previousPoint);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LineTo(
        IntPtr hdc,
        int x,
        int y);

    private sealed class GdiBrush : IDisposable
    {
        public GdiBrush(uint color)
        {
            Handle = CreateSolidBrush(color);

            if (Handle == IntPtr.Zero)
                throw new Win32Exception(
                    Marshal.GetLastWin32Error());
        }

        public IntPtr Handle { get; }

        public void Dispose()
        {
            if (Handle != IntPtr.Zero)
                DeleteObject(Handle);
        }
    }

    private sealed class GdiPen : IDisposable
    {
        public GdiPen(int width, uint color)
        {
            Handle = CreatePen(0, width, color);

            if (Handle == IntPtr.Zero)
                throw new Win32Exception(
                    Marshal.GetLastWin32Error());
        }

        public IntPtr Handle { get; }

        public void Dispose()
        {
            if (Handle != IntPtr.Zero)
                DeleteObject(Handle);
        }
    }

    // ============================================================
    // NATIVE STRUCTURES
    // ============================================================

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIZE
    {
        public int cx;
        public int cy;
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

        public ushort tmFirstChar;
        public ushort tmLastChar;
        public ushort tmDefaultChar;
        public ushort tmBreakChar;

        public byte tmItalic;
        public byte tmUnderlined;
        public byte tmStruckOut;
        public byte tmPitchAndFamily;
        public byte tmCharSet;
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

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate IntPtr SubclassProc(
        IntPtr hwnd,
        uint message,
        nuint wParam,
        nint lParam,
        nuint subclassId,
        nuint referenceData);
}