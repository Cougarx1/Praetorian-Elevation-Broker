# Praetorian Elevation Broker

**Windows 11 x64 · v1.2.5 · Praetorian Systems**

Praetorian Elevation Broker (PEB) lets a registered Windows client request an administrative action. You review the executable, arguments, working directory, client and reason in a separate window. You can deny the request or approve that specific command. The client receives the result and the broker records the decision in a local audit log.

[Download the signed installer](https://github.com/Cougarx1/Praetorian-Elevation-Broker/releases/download/v1.2.5/Praetorian-PEB-Setup.exe) · [Install or upgrade](DEPLOYMENT.md) · [Release notes](docs/releases/v1.2.5.md) · [Checksums](https://github.com/Cougarx1/Praetorian-Elevation-Broker/releases/download/v1.2.5/SHA256SUMS.txt)

## Before you install

- Use **Windows 11 x64** and an existing Windows account. Setup needs administrator approval. For privileged execution, use an administrator account with User Account Control (UAC) enabled and a linked elevated token. A standard account alone cannot supply that token.
- PEB uses a **private code-signing hierarchy**. On a new computer, Setup asks you to authorize machine-wide trust in the Praetorian root and issuing CA. This decision affects other software on the machine. Read the [certificate reference](https://praetoriansystems.us/peb/trust/) first. You need network access for initial trust authentication and uncached certificate checks.
- Use the single signed `Praetorian-PEB-Setup.exe`. It includes the x64 .NET 10 Desktop Runtime installer and the application runtimes. Installation needs no SDK, AI client, additional ZIP, signing credentials or manual certificate imports.

**Verify the installer before opening it.** The signed EXE is 227,190,112 bytes. Check its SHA-256 against an independently authenticated release value. This page and the adjacent checksum are useful for comparison but share the same distribution channel.

```text
E5A04401B90D0B68869DE9F3C896D2E3C60ABB0004E25FB24DBE43AB652A5BD5
```

Follow the [step-by-step guide](DEPLOYMENT.md) for the PowerShell hash check, the Windows prompts, operator selection, certificate review and first request. The signed v1.2.5 window retains the label **Private internal distribution** and a legacy help address. Keep this guide open. It covers the published executable.

## What changes in v1.2.5

Long commands now have a scrollable argument area and visible decision buttons. Review both panes to the end before approving. Setup clarifies which checks and confirmations remain, validates the new publisher certificate and supports an in-place upgrade from a recognized signed installation. The bundled application runtimes and optional shared Desktop prerequisite are version 10.0.16.

## After installation

Setup configures two automatically starting Windows services, `HAL9000PEB.Helper` and `HAL9000PEB.Core`, and registers the signed command-line bridge for the confirmed operator. There is no dashboard to start. Sign in as that person, open a normal PowerShell window and follow [the identity check](DEPLOYMENT.md#first-request). A registered client can also preview actions and submit native, PowerShell or CMD requests. A client must meet PEB's identity policy. Installing an AI application alone grants it no privileges.

The [release notes](docs/releases/v1.2.5.md) describe the tested upgrade, approval, denial and remaining limits. See [troubleshooting and removal](DEPLOYMENT.md#troubleshooting) before retrying a failed installation or uninstalling.

## Source

The [source guide](BUILDING.md) explains the published snapshot, development build and tests. For installation, use the signed asset on the [v1.2.5 release page](https://github.com/Cougarx1/Praetorian-Elevation-Broker/releases/tag/v1.2.5). GitHub's source archives contain development files.
