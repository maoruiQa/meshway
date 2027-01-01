using System.Runtime.InteropServices;

namespace Meshway.Desktop;

internal static class ProfileProtection
{
    private static readonly byte[] Prefix = "MWP1"u8.ToArray();

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Size;
        public IntPtr Data;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptProtectData(ref DataBlob input, string? description, IntPtr entropy, IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptUnprotectData(ref DataBlob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    public static byte[] Protect(byte[] plaintext)
    {
        var input = Allocate(plaintext);
        try
        {
            if (!CryptProtectData(ref input, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out var output))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try { return Prefix.Concat(Copy(output)).ToArray(); }
            finally { LocalFree(output.Data); }
        }
        finally { Marshal.FreeHGlobal(input.Data); }
    }

    public static byte[] Unprotect(byte[] encoded)
    {
        if (!encoded.AsSpan().StartsWith(Prefix)) return encoded;
        var input = Allocate(encoded.AsSpan(Prefix.Length).ToArray());
        try
        {
            if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out var output))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try { return Copy(output); }
            finally { LocalFree(output.Data); }
        }
        finally { Marshal.FreeHGlobal(input.Data); }
    }

    private static DataBlob Allocate(byte[] bytes)
    {
        var memory = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, memory, bytes.Length);
        return new DataBlob { Size = bytes.Length, Data = memory };
    }

    private static byte[] Copy(DataBlob blob)
    {
        var bytes = new byte[blob.Size];
        Marshal.Copy(blob.Data, bytes, 0, bytes.Length);
        return bytes;
    }
}
