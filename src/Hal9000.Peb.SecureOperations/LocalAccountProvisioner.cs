using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;

namespace Hal9000.Peb.SecureOperations;

internal sealed record LocalAccountResult(bool Success, string? AccountSid, string? ErrorCode);

internal static class LocalAccountProvisioner
{
    private const uint USER_PRIV_USER = 1;
    private const uint UF_SCRIPT = 0x0001;
    private const uint UF_NORMAL_ACCOUNT = 0x0200;
    private const int NERR_Success = 0;
    private const int NERR_UserExists = 2224;

    [StructLayout(LayoutKind.Sequential)]
    private struct USER_INFO_1
    {
        public IntPtr Name;
        public IntPtr Password;
        public uint PasswordAge;
        public uint Privilege;
        public IntPtr HomeDirectory;
        public IntPtr Comment;
        public uint Flags;
        public IntPtr ScriptPath;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserAdd(string? serverName, uint level,
        ref USER_INFO_1 buffer, out uint parameterError);

    internal static bool IsValidAccountName(string? accountName)
        => !string.IsNullOrWhiteSpace(accountName)
           && accountName.Length <= 256
           && accountName.IndexOfAny(['"', '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '@']) < 0
           && accountName != "." && accountName != "..";

    internal static bool SecureEquals(SecureString left, SecureString right)
    {
        if (left.Length != right.Length) return false;
        IntPtr a = IntPtr.Zero;
        IntPtr b = IntPtr.Zero;
        int difference = 0;
        try
        {
            a = Marshal.SecureStringToGlobalAllocUnicode(left);
            b = Marshal.SecureStringToGlobalAllocUnicode(right);
            for (int i = 0; i < left.Length; i++)
                difference |= Marshal.ReadInt16(a, i * sizeof(char)) ^ Marshal.ReadInt16(b, i * sizeof(char));
            return difference == 0;
        }
        finally
        {
            if (a != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(a);
            if (b != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(b);
        }
    }

    internal static LocalAccountResult Create(string accountName, SecureString password)
    {
        if (!IsValidAccountName(accountName))
            return new LocalAccountResult(false, null, "INVALID_ACCOUNT_NAME");

        IntPtr name = IntPtr.Zero;
        IntPtr secret = IntPtr.Zero;
        try
        {
            name = Marshal.StringToHGlobalUni(accountName);
            secret = Marshal.SecureStringToGlobalAllocUnicode(password);
            var info = new USER_INFO_1
            {
                Name = name,
                Password = secret,
                Privilege = USER_PRIV_USER,
                Flags = UF_SCRIPT | UF_NORMAL_ACCOUNT
            };
            int status = NetUserAdd(null, 1, ref info, out _);
            if (status == NERR_UserExists)
                return new LocalAccountResult(false, null, "ACCOUNT_ALREADY_EXISTS");
            if (status != NERR_Success)
                return new LocalAccountResult(false, null, $"NET_USER_ADD_FAILED_{status}");

            string sid = ((SecurityIdentifier)new NTAccount(Environment.MachineName, accountName)
                .Translate(typeof(SecurityIdentifier))).Value;
            return new LocalAccountResult(true, sid, null);
        }
        catch
        {
            return new LocalAccountResult(false, null, "ACCOUNT_CREATION_FAILED");
        }
        finally
        {
            if (secret != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(secret);
            if (name != IntPtr.Zero) Marshal.FreeHGlobal(name);
        }
    }
}
