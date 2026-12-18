using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Aegis.App.IO;

public enum StorageMediaKind
{
    Unknown,
    NonRotational,
    RotationalLike
}

public enum FileErasureMethod
{
    AlreadyAbsent,
    OverwriteAndDelete,
    DeleteOnly
}

public sealed record SecureFileEraseResult(
    string OriginalPath,
    FileErasureMethod Method,
    StorageMediaKind Storage,
    bool Deleted,
    string? Warning,
    bool CryptographicKeyDestroyed = false);

public static unsafe partial class SecureFileEraser
{
    private const int DefaultPasses = 1;
    private const int DefaultBufferSize = 64 * 1024;

    private const int MaximumPasses = 7;
    private const int MinimumBufferSize = 4096;
    private const int MaximumBufferSize = 4 * 1024 * 1024;

    private const int MaxPath = 260;
    private const int StreamNameCapacity = MaxPath + 36;

    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint DeleteAccess = 0x00010000;
    private const uint WriteAttributes = 0x00000100;

    private const uint ShareRead = 0x00000001;
    private const uint ShareWrite = 0x00000002;
    private const uint ShareDelete = 0x00000004;
    private const uint ShareAll = ShareRead | ShareWrite | ShareDelete;

    private const uint OpenExisting = 3;

    private const uint FileFlagWriteThrough = 0x80000000;

    private const uint IoctlVolumeGetDiskExtents = 0x00560000;
    private const uint IoctlStorageQueryProperty = 0x002D1400;

    private const uint StorageDeviceSeekPenaltyProperty = 7;

    private const int ErrorHandleEof = 38;

    // FILE_INFO_BY_HANDLE_CLASS values.
    private const int FileBasicInfoClass = 0;
    private const int FileDispositionInfoClass = 4;
    private const int FileIdInfoClass = 18;

    private static readonly IntPtr InvalidHandleValue = new(-1);

    // ============================================================
    // PUBLIC API
    // ============================================================

    /// <summary>
    /// Destroys the encryption key before attempting filesystem erasure.
    ///
    /// Cancellation is honored before key destruction.
    /// Once key destruction succeeds, cancellation is ignored.
    ///
    /// If filesystem erasure subsequently throws, the key may already
    /// have been destroyed. The caller must not assume otherwise.
    /// </summary>
    public static Task<SecureFileEraseResult> EraseEncryptedFileAsync(
        string path,
        Action destroyEncryptionKey,
        int passes = DefaultPasses,
        int bufferSize = DefaultBufferSize,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destroyEncryptionKey);

        ValidateArguments(path, passes, bufferSize);

        var fullPath = Path.GetFullPath(path);

        cancellationToken.ThrowIfCancellationRequested();

        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            // This must happen before filesystem erasure.
            destroyEncryptionKey();

            // No cancellation after successful key destruction.
            var result =
                EraseFileCore(fullPath, passes, bufferSize);

            return result with
            {
                CryptographicKeyDestroyed = true
            };

        }, CancellationToken.None);
    }

    /// <summary>
    /// Performs best-effort filesystem overwriting and deletion.
    ///
    /// Cancellation is honored before the destructive operation starts.
    /// </summary>
    private static Task<SecureFileEraseResult> EraseFileAsync(
        string path,
        int passes = DefaultPasses,
        int bufferSize = DefaultBufferSize,
        CancellationToken cancellationToken = default)
    {
        ValidateArguments(path, passes, bufferSize);

        var fullPath = Path.GetFullPath(path);

        cancellationToken.ThrowIfCancellationRequested();

        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            return EraseFileCore(
                fullPath,
                passes,
                bufferSize);

        }, CancellationToken.None);
    }

    /// <summary>
    /// Compatibility wrapper.
    /// </summary>
    public static Task<SecureFileEraseResult> SecurelyEraseFileAsync(
        string path,
        int passes = DefaultPasses,
        int bufferSize = DefaultBufferSize)
    {
        return EraseFileAsync(path, passes, bufferSize);
    }

    // ============================================================
    // VALIDATION
    // ============================================================

    private static void ValidateArguments(
        string path,
        int passes,
        int bufferSize)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException(
                "A valid file path is required.",
                nameof(path));
        }

        if (passes is < 1 or > MaximumPasses)
        {
            throw new ArgumentOutOfRangeException(
                nameof(passes));
        }

        if (bufferSize is < MinimumBufferSize or > MaximumBufferSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(bufferSize));
        }
    }

    // ============================================================
    // CORE ERASURE
    // ============================================================

    private static SecureFileEraseResult EraseFileCore(
        string path,
        int passes,
        int bufferSize)
    {
        var fullPath = Path.GetFullPath(path);

        var warnings = new List<string>();

        FileIdentity originalIdentity;

        StorageMediaKind storage;

        // --------------------------------------------------------
        // INSPECTION AND ALTERNATE STREAM PROCESSING
        // --------------------------------------------------------

        // IMPORTANT:
        // This handle must be closed before the exclusive primary
        // file handle is opened later.
        //
        // Keeping this handle open would cause the exclusive open
        // to fail with ERROR_SHARING_VIOLATION.

        using (var initialHandle = OpenFile(
            fullPath,
            GenericRead | WriteAttributes,
            ShareAll,
            OpenExisting,
            0))
        {
            if (initialHandle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();

                if (IsNotFoundError(error))
                    return AlreadyAbsent(fullPath);

                throw new Win32Exception(
                    error,
                    "Unable to open the target file for inspection.");
            }

            var initialInfo =
                GetFileInformation(initialHandle);

            var originalAttributes = (FileAttributes)initialInfo.FileAttributes;

            if ((originalAttributes & FileAttributes.Directory) != 0)
            {
                throw new IOException(
                    "Directories cannot be passed to the file erasure engine.");
            }

            if ((originalAttributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException(
                    "Reparse points are not supported.");
            }

            // Use the modern 128-bit file ID.
            originalIdentity = GetFileIdentity(initialHandle);

            var originalLinkCount = initialInfo.NumberOfLinks;

            // ----------------------------------------------------
            // ATTRIBUTE WARNINGS
            // ----------------------------------------------------

            if ((originalAttributes & FileAttributes.SparseFile) != 0)
            {
                warnings.Add(
                    "Sparse file detected. Logical overwriting cannot " +
                    "guarantee removal of previously deallocated storage.");
            }

            if ((originalAttributes & FileAttributes.Compressed) != 0)
            {
                warnings.Add(
                    "NTFS compression detected. Compression may affect " +
                    "the underlying storage writes.");
            }

            if ((originalAttributes & FileAttributes.Encrypted) != 0)
            {
                warnings.Add(
                    "EFS encryption detected. EFS keys and certificates " +
                    "are not destroyed by this operation.");
            }

            if ((originalAttributes & FileAttributes.Offline) != 0)
            {
                warnings.Add(
                    "Offline attribute detected. Data may be managed " +
                    "by an external storage provider.");
            }

            // ----------------------------------------------------
            // HARD-LINK DETECTION
            // ----------------------------------------------------

            if (originalLinkCount > 1)
            {
                warnings.Add(
                    $"The file has {originalLinkCount} hard links. " +
                    "Overwriting affects shared file contents, but " +
                    "deleting this directory entry does not remove " +
                    "other hard links.");
            }

            // ----------------------------------------------------
            // STORAGE DETECTION
            // ----------------------------------------------------

            storage = DetectStorageMedia(fullPath);

            // ----------------------------------------------------
            // HANDLE-BASED ATTRIBUTE NORMALIZATION
            // ----------------------------------------------------

            NormalizeFileAttributes(
                initialHandle,
                originalAttributes);

            // ----------------------------------------------------
            // ENUMERATE ALTERNATE DATA STREAMS
            // ----------------------------------------------------

            var alternateStreams =
                EnumerateAlternateDataStreams(fullPath);

            // ----------------------------------------------------
            // OVERWRITE ALTERNATE DATA STREAMS
            // ----------------------------------------------------

            foreach (var streamName in alternateStreams)
            {
                var streamPath = fullPath + streamName;

                OverwriteAlternateStream(
                    streamPath,
                    originalIdentity,
                    passes,
                    bufferSize);
            }

            // All alternate stream handles are disposed by their
            // respective methods before this scope ends.
        }

        // --------------------------------------------------------
        // ACQUIRE EXCLUSIVE PRIMARY FILE HANDLE
        // --------------------------------------------------------

        // At this point:
        // - initialHandle is closed;
        // - stream enumeration handles are closed;
        // - alternate stream handles are closed.
        //
        // Share mode zero prevents compatible new opens while
        // the primary stream is overwritten and marked for deletion.

        using (var targetHandle = OpenFile(
            fullPath,
            GenericRead | GenericWrite | DeleteAccess,
            0,
            OpenExisting,
            FileFlagWriteThrough))
        {
            if (targetHandle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();

                throw new Win32Exception(
                    error,
                    $"Unable to open the target exclusively for erasure. " +
                    $"Win32 error: {error}.");
            }

            // ----------------------------------------------------
            // VERIFY FILE IDENTITY
            // ----------------------------------------------------

            var targetIdentity =
                GetFileIdentity(targetHandle);

            if (targetIdentity != originalIdentity)
            {
                throw new IOException(
                    "The target pathname now refers to a different " +
                    "file object. Erasure was stopped.");
            }

            // ----------------------------------------------------
            // OVERWRITE PRIMARY STREAM
            // ----------------------------------------------------

            // The FileStream takes ownership of targetHandle.
            // It is disposed before deletion verification.

            using var stream = CreateOwnedFileStream(
                targetHandle,
                FileAccess.ReadWrite,
                bufferSize);

            OverwriteStream(
                stream,
                passes,
                bufferSize);

            // ------------------------------------------------
            // MARK THIS EXACT FILE OBJECT FOR DELETION
            // ------------------------------------------------

            MarkFileForDeletion(stream.SafeFileHandle);

            // FileStream disposal closes the underlying handle.
        }

        // --------------------------------------------------------
        // VERIFY ORIGINAL PATH NO LONGER REFERENCES FILE
        // --------------------------------------------------------

        VerifyOriginalPathNoLongerReferencesFile(
            fullPath,
            originalIdentity);

        // --------------------------------------------------------
        // STORAGE WARNINGS
        // --------------------------------------------------------

        switch (storage)
        {
            case StorageMediaKind.RotationalLike:
                warnings.Add(
                    "Rotational storage detected. Filesystem overwriting " +
                    "cannot guarantee physical-sector erasure.");
                break;

            case StorageMediaKind.NonRotational:
                warnings.Add(
                    "Non-rotational storage detected. Wear-leveling, " +
                    "over-provisioning, and flash translation may preserve " +
                    "previous physical pages.");
                break;

            default:
                warnings.Add(
                    "Storage type could not be established. Physical " +
                    "erasure cannot be verified.");
                break;
        }

        warnings.Add(
            "Alternate data streams were enumerated and processed before " +
            "exclusive primary-file access. A concurrent process could " +
            "create an alternate stream during the interval before " +
            "exclusive access was acquired.");

        warnings.Add(
            "Filesystem journals, MFT records, directory indexes, " +
            "and historical filename metadata may retain information.");

        warnings.Add(
            "Volume Shadow Copies, backups, snapshots, and independent " +
            "copies are not erased by this operation.");

        return new SecureFileEraseResult(
            fullPath,
            FileErasureMethod.OverwriteAndDelete,
            storage,
            true,
            string.Join(" ", warnings));
    }

    // ============================================================
    // FILE IDENTITY
    // ============================================================

    // FILE_ID_INFO:
    // ULONGLONG VolumeSerialNumber;
    // FILE_ID_128 FileId;
    //
    // The file ID is 128 bits.

    private readonly record struct FileIdentity(
        ulong VolumeSerialNumber,
        ulong FileIdLow,
        ulong FileIdHigh);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdInfo
    {
        public ulong VolumeSerialNumber;
        public fixed byte FileId[16];
    }

    private static FileIdentity GetFileIdentity(
        SafeFileHandle handle)
    {
        FileIdInfo information = default;

        if (!GetFileInformationByHandleEx(
                handle,
                FileIdInfoClass,
                &information,
                (uint)sizeof(FileIdInfo)))
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "Unable to obtain the 128-bit file identity.");
        }

        var fileId = information.FileId;

        var low = BinaryPrimitives.ReadUInt64LittleEndian(
            new ReadOnlySpan<byte>(fileId, 8));

        var high = BinaryPrimitives.ReadUInt64LittleEndian(
            new ReadOnlySpan<byte>(fileId + 8, 8));

        return new FileIdentity(
            information.VolumeSerialNumber,
            low,
            high);
    }

    private static ByHandleFileInformation GetFileInformation(
        SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(
            handle,
            out var information))
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "Unable to obtain file information.");
        }

        return information;
    }

    // ============================================================
    // ATTRIBUTE NORMALIZATION
    // ============================================================

    [StructLayout(LayoutKind.Sequential)]
    private struct FileBasicInfo
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
    }

    private static void NormalizeFileAttributes(
        SafeFileHandle handle,
        FileAttributes originalAttributes)
    {
        FileBasicInfo information = default;

        if (!GetFileInformationByHandleEx(
            handle,
            FileBasicInfoClass,
            &information,
            (uint)sizeof(FileBasicInfo)))
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "Unable to read file basic information.");
        }

        var normalized =
            (uint)originalAttributes
            & ~(uint)FileAttributes.ReadOnly
            & ~(uint)FileAttributes.Hidden
            & ~(uint)FileAttributes.System
            & ~(uint)FileAttributes.Archive
            & ~(uint)FileAttributes.Temporary
            & ~(uint)FileAttributes.NotContentIndexed;

        if (normalized == 0)
            normalized = (uint)FileAttributes.Normal;

        information.FileAttributes = normalized;

        if (!SetFileInformationByHandle(
            handle,
            FileBasicInfoClass,
            &information,
            (uint)sizeof(FileBasicInfo)))
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "Unable to normalize file attributes.");
        }
    }

    // ============================================================
    // FILESTREAM OWNERSHIP
    // ============================================================

    private static FileStream CreateOwnedFileStream(
        SafeFileHandle handle,
        FileAccess access,
        int bufferSize)
    {
        try
        {
            return new FileStream(
                handle,
                access,
                bufferSize,
                isAsync: false);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    // ============================================================
    // PRIMARY AND ALTERNATE STREAM OVERWRITE
    // ============================================================

    private static void OverwriteStream(
        FileStream stream,
        int passes,
        int bufferSize)
    {
        var zeros = new byte[bufferSize];

        try
        {
            var originalLength = stream.Length;

            for (var pass = 0; pass < passes; pass++)
            {
                stream.Position = 0;

                var remaining = originalLength;

                while (remaining > 0)
                {
                    var count = (int)Math.Min(
                        zeros.Length,
                        remaining);

                    stream.Write(
                        zeros,
                        0,
                        count);

                    remaining -= count;
                }

                stream.Flush(flushToDisk: true);
            }

            if (stream.Length != originalLength)
            {
                throw new IOException(
                    "The file length changed during overwriting.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(zeros);
        }
    }

    private static void OverwriteAlternateStream(
        string streamPath,
        FileIdentity expectedIdentity,
        int passes,
        int bufferSize)
    {
        var handle = OpenFile(
            streamPath,
            GenericRead | GenericWrite,
            ShareAll,
            OpenExisting,
            FileFlagWriteThrough);

        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();

            handle.Dispose();

            throw new Win32Exception(
                error,
                "Unable to open an alternate data stream.");
        }

        // FileStream takes ownership of the handle.
        using var stream = CreateOwnedFileStream(
            handle,
            FileAccess.ReadWrite,
            bufferSize);

        var actualIdentity =
            GetFileIdentity(stream.SafeFileHandle);

        if (actualIdentity != expectedIdentity)
        {
            throw new IOException(
                "An alternate data stream resolved to a different " +
                "file object. Erasure was stopped.");
        }

        OverwriteStream(
            stream,
            passes,
            bufferSize);
    }

    // ============================================================
    // HANDLE-BASED DELETION
    // ============================================================

    // FILE_DISPOSITION_INFO contains a one-byte BOOLEAN.
    // It is NOT a four-byte Win32 BOOL.

    [StructLayout(LayoutKind.Sequential)]
    private struct FileDispositionInfo
    {
        public byte DeleteFile;
    }

    private static void MarkFileForDeletion(
        SafeFileHandle handle)
    {
        FileDispositionInfo disposition = new()
        {
            DeleteFile = 1
        };

        if (!SetFileInformationByHandle(
            handle,
            FileDispositionInfoClass,
            &disposition,
            (uint)sizeof(FileDispositionInfo)))
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "Unable to mark the opened file object for deletion.");
        }
    }

    private static void VerifyOriginalPathNoLongerReferencesFile(
        string path,
        FileIdentity originalIdentity)
    {
        using var handle = OpenFile(
            path,
            GenericRead,
            ShareAll,
            OpenExisting,
            0);

        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();

            if (IsNotFoundError(error))
                return;

            throw new Win32Exception(
                error,
                "Unable to verify deletion.");
        }

        var currentIdentity =
            GetFileIdentity(handle);

        if (currentIdentity == originalIdentity)
        {
            throw new IOException(
                "The original file object is still accessible at its path.");
        }

        // A different file object now occupies the original pathname.
        // It is deliberately left untouched.
    }

    // ============================================================
    // ALTERNATE DATA STREAM ENUMERATION
    // ============================================================

    private static List<string> EnumerateAlternateDataStreams(
        string path)
    {
        var streams = new List<string>();

        var unique = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        Win32FindStreamData data = default;

        var findHandle = FindFirstStreamW(
            path,
            0,
            &data,
            0);

        if (findHandle == InvalidHandleValue)
        {
            var error = Marshal.GetLastWin32Error();

            if (error == ErrorHandleEof)
                return streams;

            throw new Win32Exception(
                error,
                "Unable to enumerate alternate data streams.");
        }

        try
        {
            AddAlternateStream(
                GetStreamName(&data),
                streams,
                unique);

            while (true)
            {
                var success = FindNextStreamW(
                    findHandle,
                    &data);

                if (!success)
                {
                    var error = Marshal.GetLastWin32Error();

                    if (error == ErrorHandleEof)
                        break;

                    throw new Win32Exception(
                        error,
                        "Alternate data stream enumeration failed.");
                }

                AddAlternateStream(
                    GetStreamName(&data),
                    streams,
                    unique);
            }
        }
        finally
        {
            FindClose(findHandle);
        }

        return streams;
    }

    private static string GetStreamName(
        Win32FindStreamData* data)
    {
        var name = data->StreamName;

        var length = 0;

        while (length < StreamNameCapacity &&
               name[length] != '\0')
        {
            length++;
        }

        return new string(name, 0, length);
    }

    private static void AddAlternateStream(
        string streamName,
        List<string> streams,
        HashSet<string> unique)
    {
        if (string.IsNullOrWhiteSpace(streamName))
            return;

        if (string.Equals(
            streamName,
            "::$DATA",
            StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!streamName.StartsWith(':') ||
            !streamName.EndsWith(
                ":$DATA",
                StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (unique.Add(streamName))
            streams.Add(streamName);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32FindStreamData
    {
        public long StreamSize;

        public fixed char StreamName[StreamNameCapacity];
    }

    // ============================================================
    // STORAGE DETECTION
    // ============================================================

    private static StorageMediaKind DetectStorageMedia(
        string path)
    {
        try
        {
            var root = Path.GetPathRoot(path);

            if (string.IsNullOrWhiteSpace(root) ||
                root.Length < 3 ||
                root[1] != ':')
            {
                return StorageMediaKind.Unknown;
            }

            var volumePath =
                @"\\.\" + root.TrimEnd('\\');

            using var volume = OpenFile(
                volumePath,
                GenericRead,
                ShareAll,
                OpenExisting,
                0);

            if (volume.IsInvalid)
                return StorageMediaKind.Unknown;

            var extents = new byte[64 * 1024];

            bool success;

            uint returned;

            fixed (byte* pExtents = extents)
            {
                success = DeviceIoControl(
                    volume,
                    IoctlVolumeGetDiskExtents,
                    null,
                    0,
                    pExtents,
                    (uint)extents.Length,
                    out returned,
                    IntPtr.Zero);
            }

            if (!success || returned < 8)
                return StorageMediaKind.Unknown;

            var count =
                BinaryPrimitives.ReadUInt32LittleEndian(
                    extents.AsSpan(0, 4));

            if (count == 0 ||
                count > (returned - 8) / 24)
            {
                return StorageMediaKind.Unknown;
            }

            var diskNumbers = new HashSet<int>();

            for (uint i = 0; i < count; i++)
            {
                var offset = checked(8 + (int)i * 24);

                var diskNumber =
                    BinaryPrimitives.ReadInt32LittleEndian(
                        extents.AsSpan(offset, 4));

                diskNumbers.Add(diskNumber);
            }

            var foundRotational = false;
            var foundUnknown = false;

            foreach (var diskNumber in diskNumbers)
            {
                var kind =
                    QueryDiskSeekPenalty(diskNumber);

                if (kind == StorageMediaKind.RotationalLike)
                {
                    foundRotational = true;
                }
                else if (kind == StorageMediaKind.Unknown)
                {
                    foundUnknown = true;
                }
            }

            if (foundRotational)
                return StorageMediaKind.RotationalLike;

            if (foundUnknown)
                return StorageMediaKind.Unknown;

            return StorageMediaKind.NonRotational;
        }
        catch (Exception ex) when (
            ex is IOException
                or UnauthorizedAccessException
                or Win32Exception
                or ArgumentException
                or NotSupportedException
                or OverflowException)
        {
            return StorageMediaKind.Unknown;
        }
    }

    private static StorageMediaKind QueryDiskSeekPenalty(
        int diskNumber)
    {
        var path = $@"\\.\PhysicalDrive{diskNumber}";

        using var disk = OpenFile(
            path,
            GenericRead,
            ShareAll,
            OpenExisting,
            0);

        if (disk.IsInvalid)
            return StorageMediaKind.Unknown;

        var input = stackalloc byte[12];
        var output = stackalloc byte[12];

        new Span<byte>(input, 12).Clear();
        new Span<byte>(output, 12).Clear();

        BinaryPrimitives.WriteUInt32LittleEndian(
            new Span<byte>(input, 4),
            StorageDeviceSeekPenaltyProperty);

        BinaryPrimitives.WriteUInt32LittleEndian(
            new Span<byte>(input + 4, 4),
            0);

        var success = DeviceIoControl(
            disk,
            IoctlStorageQueryProperty,
            input,
            12,
            output,
            12,
            out var returned,
            IntPtr.Zero);

        if (!success || returned < 9)
            return StorageMediaKind.Unknown;

        return output[8] != 0
            ? StorageMediaKind.RotationalLike
            : StorageMediaKind.NonRotational;
    }

    // ============================================================
    // FILE HANDLE HELPERS
    // ============================================================

    private static SafeFileHandle OpenFile(
        string path,
        uint desiredAccess,
        uint shareMode,
        uint creationDisposition,
        uint flagsAndAttributes)
    {
        var rawHandle = CreateFileW(
            path,
            desiredAccess,
            shareMode,
            IntPtr.Zero,
            creationDisposition,
            flagsAndAttributes,
            IntPtr.Zero);

        return new SafeFileHandle(
            rawHandle,
            ownsHandle: true);
    }

    private static bool IsNotFoundError(int error)
    {
        // ERROR_FILE_NOT_FOUND = 2
        // ERROR_PATH_NOT_FOUND = 3
        return error is 2 or 3;
    }

    private static SecureFileEraseResult AlreadyAbsent(
        string path)
    {
        return new SecureFileEraseResult(
            path,
            FileErasureMethod.AlreadyAbsent,
            StorageMediaKind.Unknown,
            true,
            null);
    }

    // ============================================================
    // NATIVE API
    // ============================================================

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateFileW",
        SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "GetFileInformationByHandle",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(
        SafeFileHandle file,
        out ByHandleFileInformation information);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "GetFileInformationByHandleEx",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(
        SafeFileHandle file,
        int fileInformationClass,
        void* fileInformation,
        uint bufferSize);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "SetFileInformationByHandle",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(
        SafeFileHandle file,
        int fileInformationClass,
        void* fileInformation,
        uint bufferSize);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "DeviceIoControl",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeviceIoControl(
        SafeFileHandle device,
        uint controlCode,
        byte* inputBuffer,
        uint inputBufferSize,
        byte* outputBuffer,
        uint outputBufferSize,
        out uint bytesReturned,
        IntPtr overlapped);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "FindFirstStreamW",
        SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr FindFirstStreamW(
        string fileName,
        int informationLevel,
        Win32FindStreamData* findStreamData,
        uint flags);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "FindNextStreamW",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FindNextStreamW(
        IntPtr findStream,
        Win32FindStreamData* findStreamData);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "FindClose",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FindClose(
        IntPtr findFile);

    // ============================================================
    // NATIVE STRUCTURES
    // ============================================================

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;

        public uint CreationTimeLow;
        public uint CreationTimeHigh;

        public uint LastAccessTimeLow;
        public uint LastAccessTimeHigh;

        public uint LastWriteTimeLow;
        public uint LastWriteTimeHigh;

        public uint VolumeSerialNumber;

        public uint FileSizeHigh;
        public uint FileSizeLow;

        public uint NumberOfLinks;

        public uint FileIndexHigh;
        public uint FileIndexLow;
    }
}