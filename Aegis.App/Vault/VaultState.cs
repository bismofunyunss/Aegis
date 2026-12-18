using System.Collections.ObjectModel;
using Aegis.App.Vault.VaultEntry;

namespace Aegis.App.Vault;

public static class VaultState
{
    // Use VaultEntry instead of VaultItem
    public static ObservableCollection<SecureVaultEntry> Items { get; } = [];
    public static bool IsDirty { get; set; }
}