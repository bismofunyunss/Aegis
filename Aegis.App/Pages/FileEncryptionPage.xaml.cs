using System.IO;
using System.Security;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Aegis.App.Ipc;
using Aegis.App.Services;
using Aegis.App.Session;
using Aegis.Contracts;
using Microsoft.Win32;
using Path = System.IO.Path;

namespace Aegis.App.Pages;

/// <summary>
///     Interaction logic for FileEncryptionPage.xaml
/// </summary>
public partial class FileEncryptionPage : IWindowResizablePage
{
    private string _baseStatusText =
        string.Empty;

    private DispatcherTimer? _cryptoStatusTimer;

    private FileOperationResult? _currentResult;

    private int _dotCount;

    private FileOperationState _fileState =
        FileOperationState.Idle;

    private bool _isSaving;

    private string _openedFileDisplayName =
        string.Empty;

    private CancellationTokenSource? _operationCts;

    private FileOperationState _previousState =
        FileOperationState.Idle;


    public FileEncryptionPage()
    {
        InitializeComponent();

        UpdateStatusDisplay();
        UpdateButtonsForState();
    }


    // =========================================================
    // BUTTON STATE
    // =========================================================

    private bool IsBusy =>
        _isSaving ||
        _fileState == FileOperationState.Encrypting ||
        _fileState == FileOperationState.Decrypting;


    public double DesiredWidth =>
        820;


    public double DesiredHeight =>
        600;


    // =========================================================
    // OPEN FILE
    // =========================================================

    private void OpenFileButton_Click(
        object sender,
        RoutedEventArgs e)
    {
        if (!ClientSessionManager.IsAuthenticated)
            return;

        if (IsBusy)
            return;

        try
        {
            var dialog =
                new OpenFileDialog
                {
                    Filter =
                        "All Files (*.*)|*.*",

                    Title =
                        "Select File",

                    CheckFileExists =
                        true,

                    RestoreDirectory =
                        true
                };

            if (dialog.ShowDialog() != true)
                return;

            LoadSelectedFile(
                dialog.FileName);
        }
        catch (Exception ex)
        {
            SetErrorStatus(
                "Unable to open file.");

            MessageBox.Show(
                ex.Message,
                "Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }


    private void LoadSelectedFile(
        string file)
    {
        if (string.IsNullOrWhiteSpace(file))
            return;

        var info =
            new FileInfo(file);

        if (!info.Exists)
        {
            MessageBox.Show(
                "The selected file does not exist.",
                "File Not Found",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);

            return;
        }

        if (info.Length == 0)
        {
            MessageBox.Show(
                "File is empty.",
                "Warning",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);

            return;
        }

        FileVars.LoadedFile =
            file;

        FileVars.FileOpened =
            true;

        FileVars.FileExtension =
            info.Extension;

        FileVars.IsEncrypted =
            false;

        FileVars.IsDecrypted =
            false;

        _openedFileDisplayName =
            Path.GetFileName(file);

        _currentResult =
            null;

        ProgressBar.Value =
            0;

        ProgressPanel.Visibility =
            Visibility.Collapsed;

        _fileState =
            FileOperationState.FileLoaded;

        UpdateStatusDisplay();
        UpdateButtonsForState();
    }


    // =========================================================
    // DRAG / DROP
    // =========================================================

    private void FileDropZone_Drop(
        object sender,
        DragEventArgs e)
    {
        if (!ClientSessionManager.IsAuthenticated)
            return;

        if (IsBusy)
            return;

        try
        {
            if (!e.Data.GetDataPresent(
                    DataFormats.FileDrop))
                return;


            if (e.Data.GetData(
                    DataFormats.FileDrop) is not string[] files ||
                files.Length == 0)
                return;

            LoadSelectedFile(
                files[0]);
        }
        catch (Exception ex)
        {
            SetErrorStatus(
                "Unable to open file.");

            MessageBox.Show(
                ex.Message,
                "Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }


    private void FileDropZone_DragOver(
        object sender,
        DragEventArgs e)
    {
        if (IsBusy)
            e.Effects =
                DragDropEffects.None;
        else if (e.Data.GetDataPresent(
                     DataFormats.FileDrop))
            e.Effects =
                DragDropEffects.Copy;
        else
            e.Effects =
                DragDropEffects.None;

        e.Handled =
            true;
    }


    // =========================================================
    // ENCRYPT
    // =========================================================

    private async void EncryptFileButton_Click(
        object sender,
        RoutedEventArgs e)
    {
        if (!ClientSessionManager.IsAuthenticated)
            return;

        if (IsBusy)
            return;

        try
        {
            await EncryptFileAsync();
        }
        catch (OperationCanceledException)
        {
            SetNeutralStatus(
                "Encryption cancelled.");
        }
        catch (IpcException ex)
        {
            SetErrorStatus(
                "Encryption failed.");

            IpcErrorHandler.Show(ex);
        }
        catch (CryptographicException ex)
        {
            SetErrorStatus(
                "Encryption failed.");

            IpcErrorHandler.Show(ex);
        }
        catch (SecurityException ex)
        {
            SetErrorStatus(
                "Security error.");

            IpcErrorHandler.Show(ex);
        }
        catch (Exception ex)
        {
            SetErrorStatus(
                "Encryption failed.");

            MessageBox.Show(
                ex.Message,
                "Encryption Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }


    private async Task EncryptFileAsync()
    {
        ValidateWorkingFile();

        _previousState =
            _fileState;

        _fileState =
            FileOperationState.Encrypting;

        UpdateStatusDisplay();
        UpdateButtonsForState();

        CancelOperationButton.IsEnabled =
            true;

        StartCryptoStatus(
            "Encrypting");

        _operationCts?.Dispose();

        _operationCts =
            new CancellationTokenSource();

        try
        {
            var result =
                await AppServices.IpcClient
                    .EncryptFileAsync(
                        FileVars.LoadedFile,
                        null,
                        _operationCts.Token) ?? throw new CryptographicException(
                    "Encryption returned no result.");

            ValidateOutputFile(
                result.OutputPath,
                "Encrypted output file was not created.");

            // Advance the working file to the encrypted output.
            SetWorkingFile(
                result.OutputPath);

            _currentResult =
                result;

            FileVars.IsEncrypted =
                true;

            FileVars.IsDecrypted =
                false;

            StopCryptoStatus();

            _fileState =
                FileOperationState.Encrypted;

            ProgressBar.Value =
                100;

            ProgressPanel.Visibility =
                Visibility.Visible;

            UpdateStatusDisplay();

            MessageBox.Show(
                "File encrypted successfully.\n\n" +
                "You can now decrypt this file or save it.",
                "Success",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch
        {
            _fileState =
                _previousState;

            UpdateStatusDisplay();

            throw;
        }
        finally
        {
            StopCryptoStatus();

            CancelOperationButton.IsEnabled =
                false;

            _operationCts?.Dispose();

            _operationCts =
                null;

            if (_currentResult == null)
            {
                ProgressBar.Value =
                    0;

                ProgressPanel.Visibility =
                    Visibility.Collapsed;
            }

            UpdateButtonsForState();
        }
    }


    // =========================================================
    // DECRYPT
    // =========================================================

    private async void DecryptFileButton_Click(
        object sender,
        RoutedEventArgs e)
    {
        if (!ClientSessionManager.IsAuthenticated)
            return;

        if (IsBusy)
            return;

        try
        {
            await DecryptFileAsync();
        }
        catch (OperationCanceledException)
        {
            SetNeutralStatus(
                "Decryption cancelled.");
        }
        catch (CryptographicException ex)
        {
            SetErrorStatus(
                "Decryption failed.");

            MessageBox.Show(
                ex.Message,
                "Decryption Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        catch (SecurityException ex)
        {
            SetErrorStatus(
                "Security error.");

            MessageBox.Show(
                ex.Message,
                "Security Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        catch (Exception ex)
        {
            SetErrorStatus(
                "Decryption failed.");

            MessageBox.Show(
                ex.Message,
                "Decryption Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }


    private async Task DecryptFileAsync()
    {
        ValidateWorkingFile();

        _previousState =
            _fileState;

        _fileState =
            FileOperationState.Decrypting;

        UpdateStatusDisplay();
        UpdateButtonsForState();

        CancelOperationButton.IsEnabled =
            true;

        StartCryptoStatus(
            "Decrypting");

        _operationCts?.Dispose();

        _operationCts =
            new CancellationTokenSource();

        try
        {
            ProgressBar.Value =
                0;

            ProgressPanel.Visibility =
                Visibility.Visible;

            var result =
                await AppServices.IpcClient
                    .DecryptFileAsync(
                        FileVars.LoadedFile,
                        cancellationToken:
                        _operationCts.Token) ?? throw new CryptographicException(
                    "The decryption service returned no result.");

            ValidateOutputFile(
                result.OutputPath,
                "The decrypted output file could not be found.");

            var outputInfo =
                new FileInfo(
                    result.OutputPath);

            if (outputInfo.Length <= 0)
                throw new InvalidDataException(
                    "The decrypted output file is empty.");

            // Advance the working file to the decrypted output.
            SetWorkingFile(
                result.OutputPath);

            _currentResult =
                result;

            FileVars.IsEncrypted =
                false;

            FileVars.IsDecrypted =
                true;

            _fileState =
                FileOperationState.Decrypted;

            StopCryptoStatus();

            ProgressBar.Value =
                100;

            UpdateStatusDisplay();

            MessageBox.Show(
                "File decrypted successfully.\n\n" +
                "You can now encrypt this file or save it.",
                "Success",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch
        {
            _fileState =
                _previousState;

            UpdateStatusDisplay();

            throw;
        }
        finally
        {
            StopCryptoStatus();

            CancelOperationButton.IsEnabled =
                false;

            _operationCts?.Dispose();

            _operationCts =
                null;

            if (_currentResult == null)
            {
                ProgressBar.Value =
                    0;

                ProgressPanel.Visibility =
                    Visibility.Collapsed;
            }

            UpdateButtonsForState();
        }
    }


    // =========================================================
    // FILE VALIDATION
    // =========================================================

    private static void ValidateWorkingFile()
    {
        if (!FileVars.FileOpened ||
            string.IsNullOrWhiteSpace(
                FileVars.LoadedFile))
            throw new InvalidOperationException(
                "Please select a file first.");

        if (!File.Exists(
                FileVars.LoadedFile))
            throw new FileNotFoundException(
                "The selected file no longer exists.",
                FileVars.LoadedFile);

        var info =
            new FileInfo(
                FileVars.LoadedFile);

        if (info.Length <= 0)
            throw new InvalidDataException(
                "The selected file is empty.");
    }


    private static void ValidateOutputFile(
        string? outputPath,
        string errorMessage)
    {
        if (string.IsNullOrWhiteSpace(outputPath))
            throw new CryptographicException(
                errorMessage);

        if (!File.Exists(outputPath))
            throw new FileNotFoundException(
                errorMessage,
                outputPath);
    }


    private static void SetWorkingFile(
        string outputPath)
    {
        var info =
            new FileInfo(outputPath);

        FileVars.LoadedFile =
            outputPath;

        FileVars.FileOpened =
            true;

        FileVars.FileExtension =
            info.Extension;
    }


    // =========================================================
    // CANCEL
    // =========================================================

    private void CancelOperationButton_Click(
        object sender,
        RoutedEventArgs e)
    {
        if (_operationCts == null)
            return;

        _operationCts.Cancel();

        CancelOperationButton.IsEnabled =
            false;

        StatusLbl.Text =
            "Cancelling...";
    }


    // =========================================================
    // SAVE
    // =========================================================

    private async void SaveFileButton_Click(
        object sender,
        RoutedEventArgs e)
    {
        if (!ClientSessionManager.IsAuthenticated)
            return;

        if (IsBusy)
            return;

        try
        {
            await SaveFileAsync();
        }
        catch (Exception ex)
        {
            SetErrorStatus(
                "Save failed.");

            MessageBox.Show(
                ex.Message,
                "Save Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }


    private async Task SaveFileAsync()
    {
        if (_currentResult == null)
            throw new InvalidOperationException(
                "There is no encrypted or decrypted output to save.");

        if (string.IsNullOrWhiteSpace(
                _currentResult.OutputPath))
            throw new InvalidOperationException(
                "The temporary output path is invalid.");

        if (!File.Exists(
                _currentResult.OutputPath))
            throw new FileNotFoundException(
                "The temporary output file no longer exists.",
                _currentResult.OutputPath);

        var defaultName =
            string.IsNullOrWhiteSpace(
                _openedFileDisplayName)
                ? "output"
                : Path.GetFileNameWithoutExtension(
                    _openedFileDisplayName);

        var suggestedExtension =
            _currentResult.SuggestedExtension;

        var dialog =
            new SaveFileDialog
            {
                Filter =
                    "All Files (*.*)|*.*",

                RestoreDirectory =
                    true,

                AddExtension =
                    true,

                DefaultExt =
                    suggestedExtension,

                FileName =
                    defaultName +
                    suggestedExtension
            };

        if (dialog.ShowDialog() != true)
            return;

        if (string.IsNullOrWhiteSpace(
                dialog.FileName))
            return;

        _isSaving =
            true;

        UpdateButtonsForState();

        try
        {
            // Both streams must be disposed before clearing the
            // working-file state.
            await using (var input =
                         new FileStream(
                             _currentResult.OutputPath,
                             FileMode.Open,
                             FileAccess.Read,
                             FileShare.Read,
                             1024 * 1024,
                             FileOptions.Asynchronous |
                             FileOptions.SequentialScan))
            {
                await using var output =
                    new FileStream(
                        dialog.FileName,
                        FileMode.Create,
                        FileAccess.Write,
                        FileShare.None,
                        1024 * 1024,
                        FileOptions.Asynchronous |
                        FileOptions.SequentialScan);
                await input.CopyToAsync(
                    output);

                await output.FlushAsync();
            }

            // Saving succeeded. Release the working-file state.
            ClearWorkingFileState();

            MessageBox.Show(
                "The file has been saved successfully.",
                "Success",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        finally
        {
            _isSaving =
                false;

            UpdateButtonsForState();
        }
    }


    // =========================================================
    // CLEAR WORKING FILE
    // =========================================================

    private void ClearWorkingFileState()
    {
        _currentResult =
            null;

        FileVars.LoadedFile =
            string.Empty;

        FileVars.FileOpened =
            false;

        FileVars.FileExtension =
            string.Empty;

        FileVars.IsEncrypted =
            false;

        FileVars.IsDecrypted =
            false;

        _openedFileDisplayName =
            string.Empty;

        ProgressBar.Value =
            0;

        ProgressPanel.Visibility =
            Visibility.Collapsed;

        _fileState =
            FileOperationState.Idle;

        UpdateStatusDisplay();
        UpdateButtonsForState();
    }


    private void UpdateButtonsForState()
    {
        if (IsBusy)
        {
            OpenFileButton.IsEnabled =
                false;

            EncryptFileButton.IsEnabled =
                false;

            DecryptFileButton.IsEnabled =
                false;

            SaveFileButton.IsEnabled =
                false;

            return;
        }

        CancelOperationButton.IsEnabled =
            false;

        switch (_fileState)
        {
            case FileOperationState.Idle:

                // Option B: all buttons remain enabled after saving.
                OpenFileButton.IsEnabled =
                    true;

                EncryptFileButton.IsEnabled =
                    true;

                DecryptFileButton.IsEnabled =
                    true;

                SaveFileButton.IsEnabled =
                    true;

                StopCryptoStatus();

                break;

            case FileOperationState.FileLoaded:

                OpenFileButton.IsEnabled =
                    true;

                EncryptFileButton.IsEnabled =
                    true;

                DecryptFileButton.IsEnabled =
                    true;

                SaveFileButton.IsEnabled =
                    false;

                break;

            case FileOperationState.Encrypted:

                OpenFileButton.IsEnabled =
                    true;

                EncryptFileButton.IsEnabled =
                    false;

                DecryptFileButton.IsEnabled =
                    true;

                SaveFileButton.IsEnabled =
                    true;

                StopCryptoStatus();

                break;

            case FileOperationState.Decrypted:

                OpenFileButton.IsEnabled =
                    true;

                EncryptFileButton.IsEnabled =
                    true;

                DecryptFileButton.IsEnabled =
                    false;

                SaveFileButton.IsEnabled =
                    true;

                StopCryptoStatus();

                break;
        }
    }


    // =========================================================
    // STATUS DISPLAY
    // =========================================================


    private void UpdateStatusDisplay()
    {
        var successful =
            _fileState is FileOperationState.Encrypted or FileOperationState.Decrypted;

        var idle =
            _fileState == FileOperationState.Idle;

        StatusDot.Fill =
            idle
                ? Brushes.DeepSkyBlue
                : successful
                    ? Brushes.LimeGreen
                    : Brushes.DeepSkyBlue;

        StatusLbl.Text =
            _fileState switch
            {
                FileOperationState.Idle =>
                    "Idle",

                FileOperationState.FileLoaded =>
                    "File loaded",

                FileOperationState.Encrypting =>
                    "Encrypting...",

                FileOperationState.Encrypted =>
                    "File encrypted successfully.",

                FileOperationState.Decrypting =>
                    "Decrypting...",

                FileOperationState.Decrypted =>
                    "File decrypted successfully.",

                _ =>
                    "Idle"
            };

        UpdateFileStatusLabel();
    }


    private void SetErrorStatus(
        string message)
    {
        StopCryptoStatus();

        StatusLbl.Text =
            message;

        StatusDot.Fill =
            Brushes.Red;

        UpdateFileStatusLabel();
        UpdateButtonsForState();
    }


    private void SetNeutralStatus(
        string message)
    {
        StopCryptoStatus();

        StatusLbl.Text =
            message;

        StatusLbl.Foreground =
            Brushes.Gray;

        StatusDot.Fill =
            Brushes.DeepSkyBlue;

        UpdateFileStatusLabel();
        UpdateButtonsForState();
    }


    // =========================================================
    // FILE STATUS
    // =========================================================

    private void UpdateFileStatusLabel()
    {
        FileStatusLbl.Foreground =
            Brushes.Gray;

        if (!FileVars.FileOpened ||
            string.IsNullOrWhiteSpace(
                _openedFileDisplayName))
        {
            FileStatusLbl.Text =
                "No file selected";

            return;
        }

        FileStatusLbl.Text =
            _openedFileDisplayName;
    }


    // =========================================================
    // CRYPTO STATUS
    // =========================================================

    private void StartCryptoStatus(
        string baseText)
    {
        _baseStatusText =
            baseText;

        _dotCount =
            0;

        _cryptoStatusTimer ??=
            new DispatcherTimer
            {
                Interval =
                    TimeSpan.FromMilliseconds(500)
            };

        _cryptoStatusTimer.Tick -=
            CryptoStatusTick;

        _cryptoStatusTimer.Tick +=
            CryptoStatusTick;

        _cryptoStatusTimer.Start();
    }


    private void StopCryptoStatus()
    {
        _cryptoStatusTimer?.Stop();

        _dotCount =
            0;
    }


    private void CryptoStatusTick(
        object? sender,
        EventArgs e)
    {
        _dotCount =
            (_dotCount + 1) % 4;

        StatusLbl.Text =
            _baseStatusText +
            new string(
                '.',
                _dotCount);
    }

    private enum FileOperationState
    {
        Idle,
        FileLoaded,
        Encrypting,
        Encrypted,
        Decrypting,
        Decrypted
    }
}

// =============================================================
// FILE STATE
// =============================================================

internal static class FileVars
{
    internal static string LoadedFile =
        string.Empty;

    internal static string FileExtension =
        string.Empty;

    internal static bool IsEncrypted;

    internal static bool IsDecrypted;

    internal static bool FileOpened { get; set; }
}