using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Aegis.App.Vault.VaultEntry;

namespace Aegis.App.Controls;

public sealed class SecureVaultCell : FrameworkElement
{
    private const double FontSizeValue = 12;
    private const double HorizontalPadding = 4;

    private const double PasswordButtonWidth = 44;

    private static readonly Typeface CellTypeface =
        new("Segoe UI");

    private static readonly Brush TextBrush =
        Brushes.White;

    private static readonly Brush SelectionBrush =
        new SolidColorBrush(Color.FromArgb(150, 65, 105, 160));

    private static readonly Brush CaretBrush =
        Brushes.White;

    public static readonly DependencyProperty FieldProperty =
        DependencyProperty.Register(
            nameof(Field),
            typeof(string),
            typeof(SecureVaultCell),
            new FrameworkPropertyMetadata(
                string.Empty,
                FrameworkPropertyMetadataOptions.AffectsRender,
                OnFieldChanged));

    public static readonly DependencyProperty IsEditingProperty =
        DependencyProperty.Register(
            nameof(IsEditing),
            typeof(bool),
            typeof(SecureVaultCell),
            new FrameworkPropertyMetadata(
                false,
                FrameworkPropertyMetadataOptions.AffectsRender,
                OnIsEditingChanged));


    private static readonly Geometry EyeGeometry =
        Geometry.Parse(
            "M 2,10 C 6,3 14,3 18,10 C 14,17 6,17 2,10 Z");

    private static readonly Geometry EyePupilGeometry =
        new EllipseGeometry(
            new Point(10, 10),
            2.5,
            2.5);

    private int _anchor;

    private char[] _buffer = [];
    private int _caret;

    private bool _initialized;

    private int _length;
    private char[] _original = [];

    private int _originalLength;

    private bool _passwordVisible;

    public SecureVaultCell()
    {
        Focusable = true;
        SnapsToDevicePixels = true;

        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        DataContextChanged += OnDataContextChanged;
    }

    private bool IsPasswordField => Field == "Password";

    public string Field
    {
        get => (string)GetValue(FieldProperty);
        set => SetValue(FieldProperty, value);
    }

    public bool IsEditing
    {
        get => (bool)GetValue(IsEditingProperty);
        set => SetValue(IsEditingProperty, value);
    }

    private int SelectionStart =>
        Math.Min(_anchor, _caret);

    private int SelectionLength =>
        Math.Abs(_anchor - _caret);

    // ============================================================
    // DEPENDENCY PROPERTY CALLBACKS
    // ============================================================

    private static void OnFieldChanged(
        DependencyObject dependencyObject,
        DependencyPropertyChangedEventArgs e)
    {
        var control = (SecureVaultCell)dependencyObject;

        control.ClearEditBuffers();

        if (control is { IsEditing: true, IsLoaded: true })
            control.BeginEdit();

        control.InvalidateVisual();
    }

    private static void OnIsEditingChanged(
        DependencyObject dependencyObject,
        DependencyPropertyChangedEventArgs e)
    {
        var control = (SecureVaultCell)dependencyObject;

        if ((bool)e.NewValue)
        {
            if (control.IsLoaded)
                control.BeginEdit();
        }
        else
        {
            control.ClearEditBuffers();
        }

        control.InvalidateVisual();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (IsEditing)
        {
            BeginEdit();
            Focus();
            Keyboard.Focus(this);
        }

        InvalidateVisual();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        ClearEditBuffers();
    }

    private void OnDataContextChanged(
        object sender,
        DependencyPropertyChangedEventArgs e)
    {
        ClearEditBuffers();

        if (IsEditing && IsLoaded)
            BeginEdit();

        InvalidateVisual();
    }

    // ============================================================
    // EDITING INITIALIZATION
    // ============================================================

    private void BeginEdit()
    {
        if (_initialized)
            return;

        if (DataContext is not SecureVaultEntry entry)
            return;

        var length = GetFieldLength(entry);
        var capacity = Math.Max(length, 16);

        _buffer = new char[capacity];
        _original = new char[capacity];

        _length = CopyField(entry, _buffer);
        _originalLength = _length;

        _buffer.AsSpan(0, _length).CopyTo(_original);

        _caret = _length;
        _anchor = _length;

        _initialized = true;

        InvalidateVisual();
    }

    private void ClearEditBuffers()
    {
        _originalLength = 0;
        _passwordVisible = false;

        ZeroChars(_buffer);
        ZeroChars(_original);

        _buffer = [];
        _original = [];

        _length = 0;
        _caret = 0;
        _anchor = 0;

        _initialized = false;
    }

    private static void ZeroChars(char[] buffer)
    {
        if (buffer.Length == 0)
            return;

        CryptographicOperations.ZeroMemory(
            MemoryMarshal.AsBytes(
                buffer.AsSpan()));
    }

    // ============================================================
    // MODEL ACCESS
    // ============================================================

    private int GetFieldLength(SecureVaultEntry entry)
    {
        return Field switch
        {
            "Account" => entry.AccountLength,
            "Username" => entry.UsernameLength,
            "Email" => entry.EmailLength,
            "Password" => entry.PasswordLength,
            "Notes" => entry.NotesLength,

            _ => throw new InvalidOperationException(
                $"Unknown vault field: {Field}")
        };
    }

    private int CopyField(
        SecureVaultEntry entry,
        Span<char> destination)
    {
        return Field switch
        {
            "Account" => entry.CopyAccountTo(destination),
            "Username" => entry.CopyUsernameTo(destination),
            "Email" => entry.CopyEmailTo(destination),
            "Password" => entry.CopyPasswordTo(destination),
            "Notes" => entry.CopyNotesTo(destination),

            _ => throw new InvalidOperationException(
                $"Unknown vault field: {Field}")
        };
    }

    private void UpdateModel()
    {
        if (DataContext is not SecureVaultEntry entry)
            return;

        ReadOnlySpan<char> value =
            _buffer.AsSpan(0, _length);

        switch (Field)
        {
            case "Account":
                entry.SetAccount(value);
                break;

            case "Username":
                entry.SetUsername(value);
                break;

            case "Email":
                entry.SetEmail(value);
                break;

            case "Password":
                entry.SetPassword(value);
                break;

            case "Notes":
                entry.SetNotes(value);
                break;

            default:
                throw new InvalidOperationException(
                    $"Unknown vault field: {Field}");
        }
    }

    // ============================================================
    // BUFFER MANAGEMENT
    // ============================================================

    private void EnsureCapacity(int required)
    {
        if (_buffer.Length >= required)
            return;

        var newCapacity = Math.Max(
            required,
            Math.Max(16, _buffer.Length * 2));

        var replacement = new char[newCapacity];

        Array.Copy(
            _buffer,
            replacement,
            _length);

        ZeroChars(_buffer);

        _buffer = replacement;
    }

    private void DeleteSelection()
    {
        var start = SelectionStart;
        var count = SelectionLength;

        if (count == 0)
            return;

        var remaining = _length - start - count;

        Array.Copy(
            _buffer,
            start + count,
            _buffer,
            start,
            remaining);

        Array.Clear(
            _buffer,
            _length - count,
            count);

        _length -= count;

        _caret = start;
        _anchor = start;
    }

    private void InsertText(ReadOnlySpan<char> text)
    {
        if (text.IsEmpty)
            return;

        var start = SelectionStart;
        var selectedLength = SelectionLength;

        var newLength = checked(
            _length - selectedLength + text.Length);

        EnsureCapacity(newLength);

        var tailLength =
            _length - start - selectedLength;

        Array.Copy(
            _buffer,
            start + selectedLength,
            _buffer,
            start + text.Length,
            tailLength);

        text.CopyTo(
            _buffer.AsSpan(
                start,
                text.Length));

        _length = newLength;

        _caret = start + text.Length;
        _anchor = _caret;

        UpdateModel();
        InvalidateVisual();
    }

    private void MoveCaret(
        int position,
        bool extendSelection)
    {
        position = Math.Clamp(
            position,
            0,
            _length);

        if (!extendSelection)
            _anchor = position;

        _caret = position;

        InvalidateVisual();
    }

    // ============================================================
    // KEYBOARD INPUT
    // ============================================================

    protected override void OnTextInput(
        TextCompositionEventArgs e)
    {
        if (!IsEditing)
        {
            base.OnTextInput(e);
            return;
        }

        if (!_initialized)
            BeginEdit();

        if (_initialized && !string.IsNullOrEmpty(e.Text))
        {
            InsertText(e.Text.AsSpan());
            e.Handled = true;
            return;
        }

        base.OnTextInput(e);
    }

    protected override void OnKeyDown(
        KeyEventArgs e)
    {
        if (!IsEditing || !_initialized)
        {
            base.OnKeyDown(e);
            return;
        }

        var shift =
            Keyboard.Modifiers.HasFlag(
                ModifierKeys.Shift);

        var control =
            Keyboard.Modifiers.HasFlag(
                ModifierKeys.Control);

        switch (e.Key)
        {
            case Key.Left:
                if (!shift && SelectionLength > 0)
                    MoveCaret(
                        SelectionStart,
                        false);
                else
                    MoveCaret(
                        _caret - 1,
                        shift);

                e.Handled = true;
                break;

            case Key.Right:
                if (!shift && SelectionLength > 0)
                    MoveCaret(
                        SelectionStart + SelectionLength,
                        false);
                else
                    MoveCaret(
                        _caret + 1,
                        shift);

                e.Handled = true;
                break;

            case Key.Home:
                MoveCaret(0, shift);
                e.Handled = true;
                break;

            case Key.End:
                MoveCaret(_length, shift);
                e.Handled = true;
                break;

            case Key.Back:
                if (SelectionLength == 0 && _caret > 0)
                    _anchor = _caret - 1;

                DeleteSelection();

                UpdateModel();
                InvalidateVisual();

                e.Handled = true;
                break;

            case Key.Delete:
                if (SelectionLength == 0 && _caret < _length)
                    _anchor = _caret + 1;

                DeleteSelection();

                UpdateModel();
                InvalidateVisual();

                e.Handled = true;
                break;

            case Key.A when control:
                _anchor = 0;
                _caret = _length;

                InvalidateVisual();

                e.Handled = true;
                break;

            case Key.Enter:
                CommitEdit();

                e.Handled = true;
                break;

            case Key.Escape:
                CancelEdit();

                e.Handled = true;
                break;

            default:
                base.OnKeyDown(e);
                break;
        }
    }

    // ============================================================
    // COMMIT / CANCEL
    // ============================================================

    private void CommitEdit()
    {
        UpdateModel();

        var grid = FindAncestor<DataGrid>(this);

        if (grid is null)
            return;

        grid.CommitEdit(
            DataGridEditingUnit.Cell,
            true);

        grid.CommitEdit(
            DataGridEditingUnit.Row,
            true);
    }

    private void CancelEdit()
    {
        if (!_initialized)
            return;

        ZeroChars(_buffer);

        _buffer = new char[
            Math.Max(_originalLength, 16)];

        _original.AsSpan(0, _originalLength).CopyTo(_buffer);

        _length = _originalLength;

        _caret = _length;
        _anchor = _length;

        UpdateModel();

        var grid = FindAncestor<DataGrid>(this);

        grid?.CancelEdit(
            DataGridEditingUnit.Cell);

        InvalidateVisual();
    }

    private static T? FindAncestor<T>(DependencyObject? current)
        where T : DependencyObject
    {
        while (current is not null)
        {
            if (current is T result)
                return result;

            current = VisualTreeHelper.GetParent(current);
        }

        return null;
    }

    // ============================================================
    // MOUSE INPUT
    // ============================================================

    protected override void OnMouseLeftButtonDown(MouseButtonEventArgs e)
    {
        base.OnMouseLeftButtonDown(e);

        if (IsPasswordField &&
            e.GetPosition(this).X >= ActualWidth - PasswordButtonWidth)
        {
            _passwordVisible = !_passwordVisible;
            InvalidateVisual();

            e.Handled = true;
            return;
        }

        if (!IsEditing)
            return;

        if (!_initialized)
            BeginEdit();

        if (!_initialized)
            return;

        Focus();
        Keyboard.Focus(this);

        var position = GetCaretFromX(e.GetPosition(this).X);

        MoveCaret(position, false);

        CaptureMouse();
        e.Handled = true;
    }

    protected override void OnMouseMove(
        MouseEventArgs e)
    {
        base.OnMouseMove(e);

        if (!IsEditing ||
            !_initialized ||
            !IsMouseCaptured ||
            e.LeftButton != MouseButtonState.Pressed)
            return;

        var position = GetCaretFromX(
            e.GetPosition(this).X);

        MoveCaret(position, true);

        e.Handled = true;
    }

    protected override void OnMouseLeftButtonUp(
        MouseButtonEventArgs e)
    {
        base.OnMouseLeftButtonUp(e);

        if (IsMouseCaptured)
            ReleaseMouseCapture();

        e.Handled = true;
    }

    private int GetCaretFromX(double x)
    {
        return GetCaretFromXCore(
            GetEditorDisplayText(),
            Math.Max(0, x - HorizontalPadding));
    }

    private int GetCaretFromXCore(string text, double target)
    {
        for (var i = 0; i <= text.Length; i++)
        {
            var width = MeasureText(text.AsSpan(0, i));

            if (target <= width)
                return i;
        }

        return _length;
    }

    // ============================================================
    // RENDERING
    // ============================================================

    protected override void OnRender(
        DrawingContext drawingContext)
    {
        base.OnRender(drawingContext);

        drawingContext.PushClip(
            new RectangleGeometry(
                new Rect(
                    0,
                    0,
                    ActualWidth,
                    ActualHeight)));

        try
        {
            if (IsEditing)
            {
                if (!_initialized)
                    BeginEdit();

                if (_initialized)
                    DrawEditor(drawingContext);
            }
            else
            {
                DrawDisplay(drawingContext);
            }
        }
        finally
        {
            drawingContext.Pop();
        }
    }

    private void DrawDisplay(DrawingContext drawingContext)
    {
        if (DataContext is not SecureVaultEntry entry)
            return;

        var length = GetFieldLength(entry);

        if (length == 0 && !IsPasswordField)
            return;

        var chars = new char[length];

        try
        {
            if (length > 0)
                CopyField(entry, chars);

            string text;

            if (IsPasswordField && !_passwordVisible)
                text = new string('•', length);
            else
                text = new string(chars);

            var availableWidth = ActualWidth -
                                 (IsPasswordField ? PasswordButtonWidth : 0);

            drawingContext.PushClip(
                new RectangleGeometry(
                    new Rect(0, 0, Math.Max(0, availableWidth), ActualHeight)));

            DrawText(drawingContext, text, HorizontalPadding, TextBrush);

            drawingContext.Pop();

            if (IsPasswordField)
                DrawPasswordButton(drawingContext);
        }
        finally
        {
            ZeroChars(chars);
        }
    }

    private void DrawEditor(DrawingContext drawingContext)
    {
        var text = GetEditorDisplayText();

        try
        {
            var availableWidth = ActualWidth -
                                 (IsPasswordField ? PasswordButtonWidth : 0);

            drawingContext.PushClip(
                new RectangleGeometry(
                    new Rect(0, 0, Math.Max(0, availableWidth), ActualHeight)));

            var textY = GetTextY(text);

            if (SelectionLength > 0)
            {
                var startX = HorizontalPadding +
                             MeasureText(text.AsSpan(0, SelectionStart));

                var selectionWidth =
                    MeasureText(text.AsSpan(SelectionStart, SelectionLength));

                drawingContext.DrawRectangle(
                    SelectionBrush,
                    null,
                    new Rect(
                        startX,
                        textY,
                        Math.Max(selectionWidth, 2),
                        GetTextHeight(text)));
            }

            DrawText(drawingContext, text, HorizontalPadding, TextBrush);

            if (IsKeyboardFocused)
            {
                var caretX = HorizontalPadding +
                             MeasureText(text.AsSpan(0, _caret));

                drawingContext.DrawLine(
                    new Pen(CaretBrush, 1),
                    new Point(caretX, textY),
                    new Point(caretX, textY + GetTextHeight(text)));
            }

            drawingContext.Pop();

            if (IsPasswordField)
                DrawPasswordButton(drawingContext);
        }
        finally
        {
            text = string.Empty;
        }
    }

    private void DrawPasswordButton(DrawingContext drawingContext)
    {
        var x = ActualWidth - PasswordButtonWidth;

        var bounds = new Rect(
            x,
            0,
            PasswordButtonWidth,
            ActualHeight);

        drawingContext.DrawRectangle(
            new SolidColorBrush(Color.FromRgb(45, 45, 45)),
            new Pen(
                new SolidColorBrush(Color.FromRgb(75, 75, 75)),
                1),
            bounds);

        const double iconSize = 18;

        var iconX = x + (PasswordButtonWidth - iconSize) / 2;
        var iconY = (ActualHeight - iconSize) / 2;

        drawingContext.PushTransform(
            new TranslateTransform(iconX, iconY));

        try
        {
            var pen = new Pen(
                Brushes.LightGray,
                1.5)
            {
                StartLineCap = PenLineCap.Round,
                EndLineCap = PenLineCap.Round,
                LineJoin = PenLineJoin.Round
            };

            drawingContext.DrawGeometry(
                null,
                pen,
                EyeGeometry);

            drawingContext.DrawGeometry(
                null,
                pen,
                EyePupilGeometry);

            // Slash when the password is hidden.
            if (!_passwordVisible)
                drawingContext.DrawLine(
                    pen,
                    new Point(3, 17),
                    new Point(17, 3));
        }
        finally
        {
            drawingContext.Pop();
        }
    }


    private string GetEditorDisplayText()
    {
        if (IsPasswordField && !_passwordVisible)
            return new string('•', _length);

        return new string(_buffer, 0, _length);
    }

    private void DrawText(
        DrawingContext drawingContext,
        string text,
        double x,
        Brush brush)
    {
        if (text.Length == 0)
            return;

        var formatted = CreateFormattedText(
            text,
            brush);

        var y = Math.Max(
            0,
            (ActualHeight - formatted.Height) / 2);

        drawingContext.DrawText(
            formatted,
            new Point(x, y));
    }

    private double GetTextY(string text)
    {
        var height = GetTextHeight(text);

        return Math.Max(
            0,
            (ActualHeight - height) / 2);
    }

    private double GetTextHeight(string text)
    {
        if (text.Length == 0)
            text = " ";

        return CreateFormattedText(
            text,
            TextBrush).Height;
    }

    private double MeasureText(ReadOnlySpan<char> value)
    {
        if (value.IsEmpty)
            return 0;

        string text = new(value);

        return CreateFormattedText(
            text,
            TextBrush).WidthIncludingTrailingWhitespace;
    }

    private FormattedText CreateFormattedText(
        string text,
        Brush brush)
    {
        return new FormattedText(
            text,
            CultureInfo.CurrentCulture,
            FlowDirection.LeftToRight,
            CellTypeface,
            FontSizeValue,
            brush,
            VisualTreeHelper.GetDpi(this).PixelsPerDip);
    }

    protected override void OnGotKeyboardFocus(
        KeyboardFocusChangedEventArgs e)
    {
        base.OnGotKeyboardFocus(e);

        if (IsEditing && !_initialized)
            BeginEdit();

        InvalidateVisual();
    }

    protected override void OnLostKeyboardFocus(
        KeyboardFocusChangedEventArgs e)
    {
        base.OnLostKeyboardFocus(e);
        InvalidateVisual();
    }
}