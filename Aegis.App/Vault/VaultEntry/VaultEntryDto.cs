namespace Aegis.App.Vault.VaultEntry;

public sealed class VaultEntryDto
{
    public byte[] Account { get; init; } = [];
    public byte[] Username { get; init; } = [];
    public byte[] Email { get; init; } = [];
    public byte[] Password { get; set; } = [];
    public byte[] Notes { get; set; } = [];
}