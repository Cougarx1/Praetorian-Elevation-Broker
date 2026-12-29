using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Hal9000.Peb.Windows;

/// <summary>
/// Lets the exact peer identify this process without granting memory, token, termination or
/// debugging rights. PROCESS_QUERY_LIMITED_INFORMATION is still subject to the process DACL;
/// neither a service account nor an interactive client receives it across identities by default.
/// Apply before opening the service's pipe, on every startup. Existing ACEs remain unchanged.
/// </summary>
internal static class ProcessIdentityAccess
{
    internal const int QueryLimitedInformation = 0x1000;

    internal static void GrantQueryAccess(IEnumerable<SecurityIdentifier> peers)
    {
        IntPtr process = GetCurrentProcess();
        RawSecurityDescriptor descriptor = ReadDescriptor(process);
        foreach (SecurityIdentifier peer in peers.Distinct()) AddQueryAccess(descriptor, peer);

        byte[] acl = new byte[descriptor.DiscretionaryAcl!.BinaryLength];
        descriptor.DiscretionaryAcl.GetBinaryForm(acl, 0);
        GCHandle pinned = GCHandle.Alloc(acl, GCHandleType.Pinned);
        try
        {
            uint error = SetSecurityInfo(process, 6 /* SE_KERNEL_OBJECT */, 4 /* DACL */,
                IntPtr.Zero, IntPtr.Zero, pinned.AddrOfPinnedObject(), IntPtr.Zero);
            if (error != 0) throw new Win32Exception((int)error, "Cannot grant peer process identity query access.");
        }
        finally { pinned.Free(); }

        if (ReadDescriptor(process).GetSddlForm(AccessControlSections.Access)
            != descriptor.GetSddlForm(AccessControlSections.Access))
            throw new InvalidOperationException("Process identity-query DACL readback mismatch.");
    }

    internal static void AddQueryAccess(RawSecurityDescriptor descriptor, SecurityIdentifier peer)
    {
        RawAcl acl = descriptor.DiscretionaryAcl
            ?? throw new InvalidOperationException("Process DACL must not be null.");
        if (acl.Count == 0) throw new InvalidOperationException("Process DACL must not be empty.");
        int insertion = acl.Count;
        for (int i = 0; i < acl.Count; i++)
        {
            if ((acl[i].AceFlags & AceFlags.Inherited) != 0 && insertion == acl.Count) insertion = i;
            if (acl[i] is CommonAce ace && ace.SecurityIdentifier == peer
                && ace.AceQualifier == AceQualifier.AccessAllowed
                && (ace.AceFlags & AceFlags.InheritOnly) == 0
                && (ace.AccessMask & QueryLimitedInformation) != 0) return;
        }
        acl.InsertAce(insertion, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed,
            QueryLimitedInformation, peer, false, null));
    }

    private static RawSecurityDescriptor ReadDescriptor(IntPtr process)
    {
        uint error = GetSecurityInfo(process, 6, 4, out _, out _, out _, out _, out IntPtr descriptor);
        if (error != 0) throw new Win32Exception((int)error, "Cannot inspect process DACL.");
        try
        {
            byte[] bytes = new byte[GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return new RawSecurityDescriptor(bytes, 0);
        }
        finally { LocalFree(descriptor); }
    }

    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("advapi32.dll")] private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("advapi32.dll")] private static extern uint GetSecurityInfo(IntPtr handle, int type, uint info,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")] private static extern uint SetSecurityInfo(IntPtr handle, int type, uint info,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);
}
