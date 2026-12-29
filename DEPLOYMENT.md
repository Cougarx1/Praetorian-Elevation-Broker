# Install or upgrade Praetorian Elevation Broker v1.2.5

[Release and downloads](https://github.com/Cougarx1/Praetorian-Elevation-Broker/releases/tag/v1.2.5) · [What changed](docs/releases/v1.2.5.md) · [Overview](README.md)

Keep this page open until you finish the first request. The signed Setup window still says **Private internal distribution**. Its completion screen lists an older documentation URL that may require private access. Use this guide throughout. No private repository access is needed.

## 1. Choose the installation path

Use **Windows 11 x64**. Setup checks for x64 and Windows build 22000 or later. ARM64, 32-bit Windows, Windows 10 and Windows Server are outside the supported release platform.

Sign in to an active, unlocked desktop. Setup needs Windows administrator authorization. The **operator** is the person who reviews requests. For the elevation test below, use an existing administrator account with UAC enabled and a normal limited session linked to its elevated token. A standard account can be selected but cannot perform that test without a linked administrator token. The administrator who authorizes Setup can be different from the operator.

### Clean installation

Use a PC with no previous PEB services, protected state or conflicting installation. Choose the Windows account you intend to use with PEB. Setup creates the production configuration, service registrations, protected approval key and client registration. You do not create a service account, generate a key yourself or supply an operator password to PEB.

### In-place upgrade

Keep the current installation in place. Finish pending requests. Setup replaces the running services, so allow for an interruption. Have a current recovery plan for the installed version and protected data before upgrading.

- Use the **same Windows operator**. Recreating an account with the same name changes its Windows security identifier (SID).
- Setup recognizes healthy, signed **1.1.3–1.1.5 and 1.2.0–1.2.4** installations with the approved predecessor identity, services, protected paths and configuration. This release was tested directly from **1.2.4**.
- Setup updates the registered bridge and publisher identity. It preserves the approval key, configuration, client restrictions and audit history. It does not transfer ownership.
- If the prior installation is incomplete, has a different signer or has been uninstalled with data left behind, stop. Do not delete state or uninstall to force a fresh start. See [troubleshooting](#troubleshooting).

## 2. Download and verify before opening

1. From the [v1.2.5 assets](https://github.com/Cougarx1/Praetorian-Elevation-Broker/releases/tag/v1.2.5), download **Praetorian-PEB-Setup.exe** and **SHA256SUMS.txt**. Leave the EXE closed. The source archives are for developers.
2. Obtain the expected **v1.2.5 EXE** hash and publisher, Praetorian Systems, through a separately authenticated channel you trust, such as a verified communication from the publisher or your administrator. A checksum delivered alongside a file cannot independently authenticate it. The certificate website identifies the CAs and does not authenticate your download.
3. Open the folder containing the EXE in File Explorer. Click its address bar, type `powershell` and press **Enter**. Run these read-only commands in that folder.

```powershell
$file = Get-Item -LiteralPath '.\Praetorian-PEB-Setup.exe' -ErrorAction Stop
$file.FullName
$file.Length
(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
```

Expect **227,190,112 bytes** and this complete [SHA-256](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash?view=powershell-5.1).

```text
E5A04401B90D0B68869DE9F3C896D2E3C60ABB0004E25FB24DBE43AB652A5BD5
```

4. Compare all 64 characters with the independent value. If you lack that value, the name or size differs, or the hashes disagree, stop before execution. Verify the actual file if your browser renamed it. Use only the file you verified.

## 3. Open Setup and check the computer

1. Double-click the verified EXE. Windows may ask for administrator consent or credentials through UAC. A PC without the private root may initially report an unrecognized publisher. If trust is uncertain or Windows policy blocks execution, stop. Do not disable security features or bypass policy.
2. Confirm the window shows **Praetorian Elevation Broker** and **1.2.5**. Acknowledge that you verified the EXE hash **before** opening it. This checkbox records your confirmation.
3. Review the suggested account. If necessary, enter `COMPUTER\user` for a local account or `DOMAIN\user` for a domain account. In the intended user's ordinary PowerShell session, `whoami` and `whoami /user` show their name and SID.
4. Select **Check installation** once. Setup stages files and protected diagnostic logs, inspects the bundle and previous installation, resolves the operator and checks certificates and runtimes. It has not yet installed PEB, the prerequisites or private trust.
5. Compare the displayed account and SID with the intended operator. Select **Use this account as the PEB operator**. If you change the account after successful checks, select **Verify operator**, then confirm the new result. If the initial check failed, fix the reported issue and run **Check installation** again.

## 4. Decide whether to trust the certificates

**New trust affects the entire computer.** Other software can be affected by trust in certificates issued under this private hierarchy. Proceed only if that is acceptable for this PC.

- **Trust already present** — Setup verifies the exact existing certificates and leaves them in place. It needs no new trust checkbox or separate CA reference lookup. Signature and revocation checks still apply.
- **Trust required** — Setup checks the included public certificate identities against the [official HTTPS reference](https://praetoriansystems.us/peb/trust/v1.json). Review **Certificate details**. Use **Open verification page** to compare with the [publisher's reference](https://praetoriansystems.us/peb/trust/). Fingerprints are read-only. There is no need to type them or import files manually.

| Certificate | Windows destination on the local computer |
| --- | --- |
| Praetorian Systems Code Signing Root CA 01 | Trusted Root Certification Authorities |
| Praetorian Systems Code Signing Issuing CA 01 | Intermediate Certification Authorities |

If Setup successfully authenticates the certificates and you accept their scope, select the authorization for the displayed public certificates. Otherwise cancel. An unreachable or redirected reference, identity mismatch, conflicting certificate or failed required revocation check can stop installation. Leave the stores intact and resolve the cause.

## 5. Install or upgrade

1. Read the component summary. Use **View bundled Microsoft license notices** to review the included terms and notices. The apps carry .NET **10.0.16**. Setup also checks the shared x64 .NET 10 Core and Desktop frameworks. If either is missing, Setup includes the bundled Microsoft Desktop Runtime **10.0.16** installer in the action. There is no separate runtime checkbox or SDK requirement. If both stable frameworks are present, Setup may leave their existing patch level unchanged.
2. Choose **Install PEB** for a fresh installation or **Upgrade PEB** for an existing one. Stop if the action disagrees with your intent. The instruction above the buttons identifies outstanding confirmations. This click authorizes the applicable trust, runtime and application changes.
3. If a prerequisite requires a restart, restart Windows and run the verified installer again. A restart request does not mean PEB finished installing.
4. Wait for **PEB 1.2.5 installed and verified**, the intended account and both services **Running**. Select **Finish**. Setup does not submit a privileged test request.

## 6. Check the installation

Open **Settings → Apps → Installed apps**. Look for **Praetorian Elevation Broker**, version **1.2.5**, publisher **Praetorian Systems**. No separate application window needs to stay open.

In Windows PowerShell check the two automatically starting services.

```powershell
Get-Service -Name HAL9000PEB.Helper, HAL9000PEB.Core |
    Select-Object Name, Status, StartType
```

Both should show `Running` and `Automatic`. Helper runs as LocalSystem. Core runs under its virtual service account. Files are under `%ProgramFiles%\HAL9000PEB\1.2.5`. Setup configures `%ProgramData%\HAL9000PEB\peb-config.json` and the signed bridge for the selected operator. Leave the protected keys, configuration and audit records in place.

## First request

Sign in as the confirmed operator and open a **normal, non-elevated Windows PowerShell** window in the active desktop session. The installed bridge works directly. No AI software or additional registration is needed for this check.

```powershell
$bridge = Join-Path $env:ProgramFiles 'HAL9000PEB\1.2.5\Hal9000.Peb.ClaudeCodeBridge.exe'
$identity = Join-Path $env:SystemRoot 'System32\whoami.exe'
& $bridge --runner native --exe $identity --arg /all --reason 'Check my elevated Windows identity'
$LASTEXITCODE
```

Review the executable, argument `/all`, reason, client and working directory. Use **PgUp/PgDn** or scroll both panes to the end for a long request. **Deny** is the default. Approve only the request you just made and only if every field matches.

- **Approve** runs Windows `whoami.exe /all`. Expect your own account, high integrity (SID `S-1-16-12288`) and exit code `0`. Keep the output private because it contains account and group identifiers.
- **Deny** refuses execution. Expect `UserDenied` and exit code `10`. You can run the same harmless check again to try the other decision.

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| Setup cannot verify trust | Check network access, date and time, the official reference and certificate status. Stop on a mismatch or policy block. Never add a certificate manually to get past the check. |
| Wrong operator or unavailable button | Verify the account and recheck the required confirmations. Upgrades must keep the existing SID. |
| Already installed | A healthy 1.2.5 installation offers **Close**. There is no same-version overwrite or automatic repair. |
| No approval appears or connection is refused | Check both services and your active, unlocked operator session. Use the installed bridge from the current version and a normal shell. |
| Failed setup or restart | Record the displayed stage and error. Preserve `setup.log` and any `runtime.log` in the protected run directory under `%ProgramFiles%\PraetorianPEBSetup`. Diagnostic staging is retained. Earlier authorized trust or runtime changes may remain after failure. |

For additional read-only diagnostics, open PowerShell **as administrator** and run each command separately.

```powershell
$bin = Join-Path $env:ProgramFiles 'HAL9000PEB\1.2.5'
& "$bin\Hal9000.Peb.Installer.exe" --verify-release
& "$bin\Hal9000.Peb.Core.exe" --status
& "$bin\Hal9000.Peb.Core.exe" --verify-audit
```

Look for successful release verification and intact audit history. Inspect the reported service, pipe, configuration and signing states even if `--status` exits with zero. Do not publicly post raw logs, audit data or credentials.

## Removal and recovery

Use **Settings → Apps → Installed apps → Praetorian Elevation Broker → Uninstall**. Review the Windows prompt and the explicit removal confirmation. This removes the selected application version, registration and services. Protected configuration, keys, audit history, shared certificates, Microsoft runtimes, older version directories and diagnostic staging can remain.

There is **no automatic rollback or supported in-place downgrade**. Uninstalling is not a rollback. A fresh install will not silently replace retained protected state. Preserve your recovery inputs and investigate the reported failure before attempting recovery.
