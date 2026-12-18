using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Aegis.App.Session;
using Aegis.App.Vault.VaultEntry;
using VaultState = Aegis.App.Vault.VaultState;

namespace Aegis.App.Pages;

public partial class VaultPage : Page
{
    public VaultPage()
    {
        InitializeComponent();

        DataGridVault.ItemsSource =
            VaultState.Items;
    }


    // ============================================================
    // ADD ENTRY
    // ============================================================

    private void AddEntry_Click(
        object sender,
        RoutedEventArgs e)
    {
        var entry =
            new SecureVaultEntry();

        VaultState.Items.Add(
            entry);

        VaultState.IsDirty = true;

        DataGridVault.SelectedItem =
            entry;

        DataGridVault.ScrollIntoView(
            entry);
    }


    // ============================================================
    // DELETE ENTRY
    // ============================================================

    private void DeleteEntry_Click(
        object sender,
        RoutedEventArgs e)
    {
        if (sender is Button { DataContext: SecureVaultEntry entry })
        {
            VaultState.Items.Remove(
                entry);

            entry.Dispose();

            VaultState.IsDirty = true;
        }
    }


    // ============================================================
    // SAVE VAULT
    // ============================================================

    private async void SaveButton_Click(
        object sender,
        RoutedEventArgs e)
    {
        try
        {
            // Make sure any active DataGrid edit is committed.
            DataGridVault.CommitEdit(
                DataGridEditingUnit.Cell,
                true);

            DataGridVault.CommitEdit(
                DataGridEditingUnit.Row,
                true);

            if (VaultState.Items.Count == 0)
            {
                MessageBox.Show(
                    "The vault contains no entries.",
                    "Nothing to Save",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);

                return;
            }

            await VaultService.SaveVaultAsync();

            MessageBox.Show(
                "Vault saved successfully.",
                "Vault",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (OperationCanceledException)
        {
            // User cancelled the operation.
        }
        catch (Exception ex)
        {
            FileLogger.Log(ex,
                "VAULT UI: Vault save failed.",
                ClientSessionManager.Current.Username);

            MessageBox.Show(
                "There was an error while saving vault.",
                "Vault Save Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void PasswordCell_PreviewMouseLeftButtonDown(
        object sender,
        MouseButtonEventArgs e)
    {
        if (sender is not DataGridCell cell)
            return;

        if (cell.IsEditing)
            return;

        DataGridVault.CurrentCell =
            new DataGridCellInfo(cell.DataContext, cell.Column);

        Keyboard.ClearFocus();

        DataGridVault.BeginEdit();

        e.Handled = true;
    }
}