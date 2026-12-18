using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Aegis.App.IO;
using Aegis.App.Ipc;
using Aegis.App.Session;

namespace Aegis.App.Vault.VaultEntry;

internal static class VaultService
{
    // ============================================================
    // SAVE VAULT
    // ============================================================

    public static async Task SaveVaultAsync(
        IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var username =
            ClientSessionManager.Current.Username;

        if (string.IsNullOrWhiteSpace(username))
            throw new InvalidOperationException(
                "No authenticated user.");

        var userFolder =
            Folders.GetUserFolder(username);

        Directory.CreateDirectory(userFolder);

        var vaultPath =
            Path.Combine(
                userFolder,
                "vault.dat");

        var tempPlaintext =
            Path.Combine(
                Path.GetTempPath(),
                $"aegis-vault-{Guid.NewGuid():N}.json");

        List<VaultEntryDto> dtoEntries = [];

        try
        {
            // ========================================================
            // BUILD DTOs
            // ========================================================

            foreach (var entry in VaultState.Items)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var accountEntry = entry.GetAccountBytes();
                var usernameEntry = entry.GetUsernameBytes();
                var emailEntry = entry.GetEmailBytes();
                var passwordEntry = entry.GetPasswordBytes();
                var notesEntry = entry.GetNotesBytes();

                try
                {
                    dtoEntries.Add(
                        new VaultEntryDto
                        {
                            Account = accountEntry,
                            Username = usernameEntry,
                            Email = emailEntry,
                            Password = passwordEntry,
                            Notes = notesEntry
                        });

                    Debug.WriteLine(
                        $"SAVE ENTRY: Account bytes = {accountEntry.Length}");

                    Debug.WriteLine(
                        $"Password bytes BEFORE serialization: {passwordEntry.Length}");

                    Debug.WriteLine(
                        $"Notes bytes BEFORE serialization: {notesEntry.Length}");

                    // Ownership transferred to the DTO.
                    accountEntry = [];
                    usernameEntry = [];
                    emailEntry = [];
                    passwordEntry = [];
                    notesEntry = [];
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(accountEntry);
                    CryptographicOperations.ZeroMemory(usernameEntry);
                    CryptographicOperations.ZeroMemory(emailEntry);
                    CryptographicOperations.ZeroMemory(passwordEntry);
                    CryptographicOperations.ZeroMemory(notesEntry);
                }
            }

            // ========================================================
            // SERIALIZE
            // ========================================================

            var json =
                JsonSerializer.Serialize(
                    dtoEntries,
                    new JsonSerializerOptions
                    {
                        WriteIndented = false
                    });

            try
            {
                await File.WriteAllTextAsync(
                    tempPlaintext,
                    json,
                    cancellationToken);
            }
            finally
            {
                json = string.Empty;
            }

            // ========================================================
            // CLEAR PLAINTEXT ARRAYS FROM DTOs
            // ========================================================

            foreach (var dto in dtoEntries)
            {
                CryptographicOperations.ZeroMemory(
                    dto.Password);

                CryptographicOperations.ZeroMemory(
                    dto.Notes);

                dto.Password =
                    [];

                dto.Notes =
                    [];
            }

            cancellationToken.ThrowIfCancellationRequested();

            // ========================================================
            // ENCRYPT TEMPORARY VAULT FILE
            // ========================================================

            var encryptionResult =
                await AppServices.Core.EncryptFile(
                    tempPlaintext,
                    progress,
                    cancellationToken) ?? throw new InvalidOperationException(
                    "File encryption returned no result.");

            var producedEncrypted =
                encryptionResult.OutputPath;

            if (string.IsNullOrWhiteSpace(producedEncrypted))
                throw new InvalidOperationException(
                    "File encryption returned an empty output path.");

            if (!File.Exists(producedEncrypted))
                throw new FileNotFoundException(
                    "Encrypted vault file was not created.",
                    producedEncrypted);

            // ========================================================
            // MOVE ENCRYPTED FILE INTO USER VAULT FOLDER
            // ========================================================

            File.Move(
                producedEncrypted,
                vaultPath,
                true);

            // ========================================================
            // MARK CLEAN
            // ========================================================

            VaultState.IsDirty =
                false;

            VaultSessionManager.Current.Touch();
        }
        finally
        {
            // ========================================================
            // ZERO DTO DATA
            // ========================================================

            foreach (var dto in dtoEntries)
            {
                CryptographicOperations.ZeroMemory(
                    dto.Password);

                CryptographicOperations.ZeroMemory(
                    dto.Notes);
            }

            dtoEntries.Clear();

            // ========================================================
            // SECURELY ERASE TEMPORARY PLAINTEXT
            // ========================================================

            try
            {
                if (File.Exists(tempPlaintext))
                    await SecureFileEraser
                        .SecurelyEraseFileAsync(
                            tempPlaintext);
            }
            catch
            {
                // Never hide the original exception.
            }
        }
    }


    // ============================================================
    // LOAD VAULT
    // ============================================================

    public static async Task LoadVaultAsync(
        IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var username =
            ClientSessionManager.Current.Username;

        if (string.IsNullOrWhiteSpace(username))
            throw new InvalidOperationException(
                "No authenticated user.");

        var userFolder =
            Folders.GetUserFolder(username);

        var vaultPath =
            Path.Combine(
                userFolder,
                "vault.dat");

        if (!File.Exists(vaultPath))
        {
            VaultState.Items.Clear();
            VaultState.IsDirty = false;
            return;
        }

        List<VaultEntryDto>? dtoEntries = null;

        string? decryptedPath = null;

        try
        {
            // ========================================================
            // DECRYPT VAULT
            // ========================================================

            var decryptResult =
                await AppServices.Core.DecryptFile(
                    vaultPath,
                    progress,
                    cancellationToken) ?? throw new InvalidOperationException(
                    "File decryption returned no result.");

            decryptedPath =
                decryptResult.OutputPath;

            if (string.IsNullOrWhiteSpace(decryptedPath))
                throw new InvalidOperationException(
                    "File decryption returned an empty output path.");

            if (!File.Exists(decryptedPath))
                throw new FileNotFoundException(
                    "Decrypted vault file was not created.",
                    decryptedPath);

            cancellationToken.ThrowIfCancellationRequested();

            // ========================================================
            // READ PLAINTEXT JSON
            // ========================================================

            var json =
                await File.ReadAllTextAsync(
                    decryptedPath,
                    cancellationToken);

            try
            {
                dtoEntries =
                    JsonSerializer.Deserialize<List<VaultEntryDto>>(
                        json) ?? [];
            }
            finally
            {
                json = string.Empty;
            }

            cancellationToken.ThrowIfCancellationRequested();

            // ========================================================
            // CLEAR CURRENT VAULT
            // ========================================================

            foreach (var existingEntry
                     in VaultState.Items)
                existingEntry.Dispose();

            VaultState.Items.Clear();

            // ========================================================
            // CREATE SECURE LIVE ENTRIES
            // ========================================================

            foreach (var dto in dtoEntries)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var entry = new SecureVaultEntry();

                try
                {
                    entry.SetAccount(dto.Account);
                    entry.SetUsername(dto.Username);
                    entry.SetEmail(dto.Email);

                    entry.SetPassword(dto.Password);
                    entry.SetNotes(dto.Notes);

                    VaultState.Items.Add(entry);
                }
                catch
                {
                    entry.Dispose();
                    throw;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(
                        dto.Password);

                    CryptographicOperations.ZeroMemory(
                        dto.Notes);

                    dto.Password =
                        [];

                    dto.Notes =
                        [];
                }
            }

            VaultState.IsDirty =
                false;

            VaultSessionManager.Current.Touch();
        }
        finally
        {
            // ========================================================
            // ZERO ANY REMAINING DTO SENSITIVE DATA
            // ========================================================

            if (dtoEntries is not null)
            {
                foreach (var dto in dtoEntries)
                {
                    CryptographicOperations.ZeroMemory(
                        dto.Password);

                    CryptographicOperations.ZeroMemory(
                        dto.Notes);
                }

                dtoEntries.Clear();
            }

            // ========================================================
            // SECURELY ERASE DECRYPTED TEMPORARY FILE
            // ========================================================

            if (!string.IsNullOrWhiteSpace(decryptedPath) &&
                File.Exists(decryptedPath))
                try
                {
                    await SecureFileEraser
                        .SecurelyEraseFileAsync(
                            decryptedPath);
                }
                catch
                {
                    // Never hide the original
                    // vault/decryption exception.
                }
        }
    }
}