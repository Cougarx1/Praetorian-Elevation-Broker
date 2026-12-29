# Working with the v1.2.5 source

For normal installation use the [signed Windows installer](https://github.com/Cougarx1/Praetorian-Elevation-Broker/releases/tag/v1.2.5) and [installation guide](DEPLOYMENT.md).

## Source correspondence

The signed installer was built from revision `2d2a1ff03d4608ebcffd6a6dfda9045d31bd7c2a`. The public tree starts with a new history. The application, services, installer, setup UI, client libraries, project definitions, locks, branding, production configuration template, packaging scripts and runtime notices match that revision. This includes the older repository address in build metadata and the Setup completion message. Use the links in this repository for v1.2.5.

The public tree excludes private release administration, infrastructure, internal reports and machine-specific acceptance drivers. Three test files locate the Microsoft-signed .NET host under the standard x64 Program Files directory. The runtime policy test checks the setup builder's SHA-512 enforcement in place of a private sandbox script. The workflow checks the published PowerShell scripts. Public documentation is written for the released installer. These changes do not alter the signed EXE.

## Development build

Use Windows 11 x64, Git and the Microsoft x64 .NET SDK **10.0.405** installed in its standard location. Use a normal PowerShell session in the repository root. Restoring requires the locked dependencies in your NuGet cache or access to their feeds.

```powershell
dotnet --version
dotnet restore .\HAL9000.PEB.sln --locked-mode -r win-x64
dotnet build .\HAL9000.PEB.sln -c Release --no-restore
dotnet test .\HAL9000.PEB.sln -c Release --no-build
```

Some tests require an interactive Windows desktop, access to certificate status services or elevated service-control permissions. Check test output for skips. Compiling the solution produces development output. The production signing identity and the private release process are not included. A development build cannot replace the authenticated publisher or serve as an upgrade to a signed installation.

On a new Windows test machine, the first check of the signed Microsoft .NET host can cause Windows to cache a public intermediate certificate. The [CI workflow](.github/workflows/ci.yml) verifies that host and its chain before the tests take certificate store snapshots. The tests still compare the full inventories before and after their operations. This preparation imports no PEB certificate and is only for development tests.

## Project layout

- `src/Praetorian.Peb.Setup` contains the interactive Windows setup and trust checks.
- `src/Hal9000.Peb.Installer` contains release verification, service registration and upgrade handling.
- `src/Hal9000.Peb.Core` and `src/Hal9000.Peb.Helper` implement the broker and session helper.
- `src/Hal9000.Peb.ApprovalUi` and `src/Hal9000.Peb.SecureOperations` contain the review and protected entry interfaces.
- `src/Hal9000.Peb.ClaudeCodeBridge` contains the registered CLI and its argument reference.
- `src/Hal9000.Peb.Tests` contains regression tests. The published [validation summary](docs/releases/v1.2.5.md) also covers native installer and interactive checks that require a separate Windows environment.
- `setup/` includes the pinned Microsoft runtime specification and notices. Third-party components retain their own terms.
