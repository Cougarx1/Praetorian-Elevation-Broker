using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Acquires OS token handles for the exact authenticated interactive session.
/// Requires the Helper to run as LocalSystem (which holds SE_TCB_PRIVILEGE,
/// SE_ASSIGNPRIMARYTOKEN_PRIVILEGE, and SE_INCREASE_QUOTA_PRIVILEGE).
/// </summary>
internal static class TokenAcquisition
{
    /// <summary>
    /// Returns a primary token only when its session and user SID match the signed request.
    /// The caller MUST close the returned handle with <see cref="Win32.CloseHandle"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The target session/SID is invalid or <c>WTSQueryUserToken</c> fails.
    /// </exception>
    internal static IntPtr GetUserToken(int targetSessionId, string expectedUserSid)
    {
        if (targetSessionId <= 0)
            throw new InvalidOperationException($"Invalid target session id {targetSessionId}.");

        uint sessionId = unchecked((uint)targetSessionId);

        if (!Win32.WTSQueryUserToken(sessionId, out IntPtr hToken))
            throw new InvalidOperationException(
                $"WTSQueryUserToken failed for session {sessionId}. " +
                $"Win32={Marshal.GetLastWin32Error()}. " +
                $"The Helper must run as LocalSystem to hold SE_TCB_PRIVILEGE.");

        try
        {
            int actualSessionId = GetTokenSessionId(hToken);
            string actualUserSid = GetTokenUserSid(hToken);
            if (actualSessionId != targetSessionId
                || !string.Equals(actualUserSid, expectedUserSid, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"SESSION_IDENTITY_MISMATCH: expected session {targetSessionId} / SID {expectedUserSid}; " +
                    $"observed session {actualSessionId} / SID {actualUserSid}.");
            }

            return hToken;
        }
        catch
        {
            Win32.CloseHandle(hToken);
            throw;
        }
    }

    internal static string GetTokenUserSid(IntPtr token)
    {
        Win32.GetTokenInformation(token, Win32.TOKEN_INFORMATION_CLASS.TokenUser,
            IntPtr.Zero, 0, out int length);
        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            if (!Win32.GetTokenInformation(token, Win32.TOKEN_INFORMATION_CLASS.TokenUser,
                    buffer, length, out _))
                throw new InvalidOperationException(
                    $"GetTokenInformation(TokenUser) failed. Win32={Marshal.GetLastWin32Error()}.");
            var user = Marshal.PtrToStructure<Win32.TOKEN_USER>(buffer);
            return new SecurityIdentifier(user.User.Sid).Value;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static int GetTokenSessionId(IntPtr token)
    {
        int size = sizeof(int);
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!Win32.GetTokenInformation(token, Win32.TOKEN_INFORMATION_CLASS.TokenSessionId,
                    buffer, size, out _))
                throw new InvalidOperationException(
                    $"GetTokenInformation(TokenSessionId) failed. Win32={Marshal.GetLastWin32Error()}.");
            return Marshal.ReadInt32(buffer);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    /// <summary>
    /// Given the user token from <see cref="GetUserToken(int, string)"/>, extracts the linked elevated
    /// (administrator) token from the UAC split-token pair and returns a duplicate primary token.
    /// The caller MUST close the returned handle with <see cref="Win32.CloseHandle"/>.
    /// </summary>
    /// <param name="userToken">User-IL token from <see cref="GetUserToken"/>.</param>
    /// <exception cref="InvalidOperationException">
    /// The account has no UAC split token (e.g. the built-in Administrator account with UAC off),
    /// or <c>DuplicateTokenEx</c> fails.
    /// </exception>
    internal static IntPtr GetLinkedElevatedToken(IntPtr userToken)
    {
        // First call to learn the required buffer size.
        Win32.GetTokenInformation(
            userToken,
            Win32.TOKEN_INFORMATION_CLASS.TokenLinkedToken,
            IntPtr.Zero,
            0,
            out int returnLength);

        IntPtr buffer = Marshal.AllocHGlobal(returnLength);
        try
        {
            if (!Win32.GetTokenInformation(
                    userToken,
                    Win32.TOKEN_INFORMATION_CLASS.TokenLinkedToken,
                    buffer,
                    returnLength,
                    out _))
            {
                throw new InvalidOperationException(
                    $"GetTokenInformation(TokenLinkedToken) failed. " +
                    $"Win32={Marshal.GetLastWin32Error()}. " +
                    $"The account may not have a UAC split-token pair (UAC off, or built-in admin).");
            }

            Win32.TOKEN_LINKED_TOKEN linked =
                Marshal.PtrToStructure<Win32.TOKEN_LINKED_TOKEN>(buffer);

            // Duplicate to get a primary token usable with CreateProcessAsUser.
            if (!Win32.DuplicateTokenEx(
                    linked.LinkedToken,
                    Win32.TOKEN_ALL_ACCESS,
                    IntPtr.Zero,
                    Win32.SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
                    Win32.TOKEN_TYPE.TokenPrimary,
                    out IntPtr hPrimary))
            {
                throw new InvalidOperationException(
                    $"DuplicateTokenEx failed for linked elevated token. " +
                    $"Win32={Marshal.GetLastWin32Error()}");
            }

            return hPrimary;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>
    /// Duplicates <paramref name="hToken"/> as a primary token.
    /// Used when <see cref="TokenMode.User"/> is requested — we still need a primary token
    /// to pass to CreateProcessAsUser, not the impersonation token from WTSQueryUserToken.
    /// The caller MUST close the returned handle with <see cref="Win32.CloseHandle"/>.
    /// </summary>
    internal static IntPtr DuplicateAsPrimary(IntPtr hToken)
    {
        if (!Win32.DuplicateTokenEx(
                hToken,
                Win32.TOKEN_ALL_ACCESS,
                IntPtr.Zero,
                Win32.SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
                Win32.TOKEN_TYPE.TokenPrimary,
                out IntPtr hPrimary))
        {
            throw new InvalidOperationException(
                $"DuplicateTokenEx(primary) failed. Win32={Marshal.GetLastWin32Error()}");
        }
        return hPrimary;
    }
}
