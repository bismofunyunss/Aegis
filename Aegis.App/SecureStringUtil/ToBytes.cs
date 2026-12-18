using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace Aegis.App.SecureStringUtil;

internal static class ToBytes
{
    public static unsafe byte[] ToUtf8Bytes(
        SecureString secureString)
    {
        ArgumentNullException.ThrowIfNull(
            secureString);

        if (secureString.Length == 0)
            return [];

        IntPtr ptr = IntPtr.Zero;

        byte[]? result = null;

        try
        {
            ptr =
                Marshal.SecureStringToGlobalAllocUnicode(
                    secureString);

            var chars =
                new ReadOnlySpan<char>(
                    (void*)ptr,
                    secureString.Length);

            var byteCount =
                Encoding.UTF8.GetByteCount(
                    chars);

            result =
                GC.AllocateUninitializedArray<byte>(
                    byteCount);

            var written =
                Encoding.UTF8.GetBytes(
                    chars,
                    result);

            if (written != byteCount)
                throw new CryptographicException(
                    "Password conversion failed.");

            return result;
        }
        catch
        {
            if (result != null)
            {
                CryptographicOperations.ZeroMemory(
                    result);
            }

            throw;
        }
        finally
        {
            if (ptr != IntPtr.Zero)
            {
                Marshal.ZeroFreeGlobalAllocUnicode(
                    ptr);
            }
        }
    }

    public static void ZeroBytes(byte[]? buffer)
    {
        if (buffer == null)
            return;

        CryptographicOperations.ZeroMemory(buffer);
    }
}