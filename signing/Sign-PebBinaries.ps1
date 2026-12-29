#Requires -Version 5.1
<#
.SYNOPSIS
    Signs and independently verifies one governed production-release stage.

.DESCRIPTION
    Production packaging invokes this script twice: signed runtime payloads first, then the
    manifest-embedded single-file Installer. The optional Setup stage signs only the Windows
    bootstrapper after its verified production bundle is embedded. Every signature uses SHA-256 plus an RFC 3161
    SHA-256 timestamp. Certificate policy is checked before SignTool receives any target.
#>
[CmdletBinding()]
param(
    [string]$Thumbprint,
    [string]$Subject,
    [Parameter(Mandatory)]
    [ValidateSet('Payload', 'Installer', 'Setup')]
    [string]$SigningStage,
    [string]$TimestampUrl,
    [Parameter(Mandatory)]
    [string]$InputDirectory
)

$ErrorActionPreference = 'Stop'
$solutionDir = Split-Path -Parent $PSScriptRoot
$InputDirectory = [IO.Path]::GetFullPath($InputDirectory)

function Get-LocalPropsValue {
    param([Parameter(Mandatory)][string]$Name)
    $localProps = Join-Path $PSScriptRoot 'PebSigning.local.props'
    if (-not (Test-Path -LiteralPath $localProps -PathType Leaf)) { return $null }
    [xml]$xml = Get-Content -LiteralPath $localProps
    $value = $xml.Project.PropertyGroup.$Name
    if ([string]::IsNullOrWhiteSpace($value)) { return $null }
    return $value.Trim()
}

if (-not $Thumbprint) { $Thumbprint = Get-LocalPropsValue -Name 'PebSignCertThumbprint' }
if (-not $Subject) { $Subject = Get-LocalPropsValue -Name 'PebSignCertSubject' }
if (-not $TimestampUrl) { $TimestampUrl = Get-LocalPropsValue -Name 'PebTimestampUrl' }
if (-not $TimestampUrl) { $TimestampUrl = 'http://timestamp.digicert.com' }

if (-not $Thumbprint -and -not $Subject) {
    throw 'Production signing requires an explicitly configured certificate thumbprint or subject.'
}
if ($Thumbprint -and $Subject) {
    throw 'Specify exactly one production signing identity: thumbprint or subject, never both.'
}
$timestampUri = [Uri]$TimestampUrl
if (-not $timestampUri.IsAbsoluteUri -or $timestampUri.Scheme -notin @('http', 'https')) {
    throw 'The RFC 3161 timestamp URL must be an absolute HTTP or HTTPS URI.'
}

$normalizedThumbprint = if ($Thumbprint) { $Thumbprint.Replace(' ', '').ToUpperInvariant() } else { $null }
if ($normalizedThumbprint -and $normalizedThumbprint -notmatch '^[0-9A-F]{40}$') {
    throw 'The production signing thumbprint must contain exactly 40 hexadecimal characters.'
}

$certificates = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
    Where-Object {
        if ($normalizedThumbprint) { $_.Thumbprint -eq $normalizedThumbprint }
        else { $_.Subject -eq $Subject }
    })
if ($certificates.Count -ne 1) {
    throw "The configured signing identity must resolve to exactly one certificate; found $($certificates.Count)."
}
$certificate = $certificates[0]
if (-not $certificate.HasPrivateKey) { throw 'The production signing certificate has no accessible private key.' }
$now = [DateTime]::UtcNow
if ($now -lt $certificate.NotBefore.ToUniversalTime() -or $now -gt $certificate.NotAfter.ToUniversalTime()) {
    throw 'The production signing certificate is not currently valid.'
}

$codeSigningOid = '1.3.6.1.5.5.7.3.3'
$lifetimeSigningOid = '1.3.6.1.4.1.311.10.3.13'
$eku = $certificate.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] }
if (-not $eku -or $codeSigningOid -notin @($eku.EnhancedKeyUsages | ForEach-Object Value)) {
    throw 'The production signing certificate must contain the Code Signing EKU.'
}
if ($lifetimeSigningOid -in @($eku.EnhancedKeyUsages | ForEach-Object Value)) {
    throw 'Lifetime Signing EKU is prohibited because it defeats timestamped post-expiry validity.'
}
$basicConstraints = $certificate.Extensions |
    Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] } |
    Select-Object -First 1
if (-not $basicConstraints -or $basicConstraints.CertificateAuthority) {
    throw 'The production signing certificate must be an end-entity certificate with CA=false.'
}
$keyUsage = $certificate.Extensions |
    Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509KeyUsageExtension] } |
    Select-Object -First 1
if (-not $keyUsage -or -not ($keyUsage.KeyUsages -band
        [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature)) {
    throw 'The production signing certificate must permit DigitalSignature.'
}

$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
$ecdsa = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($certificate)
try {
    if ($rsa) {
        if ($rsa.KeySize -lt 3072) { throw 'Production RSA code-signing keys must be at least 3072 bits.' }
    }
    elseif ($ecdsa) {
        if ($ecdsa.KeySize -lt 256) { throw 'Production ECDSA code-signing keys must be at least 256 bits.' }
    }
    else { throw 'Production signing supports only RSA or ECDSA certificates.' }
}
finally {
    if ($rsa) { $rsa.Dispose() }
    if ($ecdsa) { $ecdsa.Dispose() }
}

$chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
try {
    $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $chain.ChainPolicy.RevocationFlag = [Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
    $chain.ChainPolicy.VerificationFlags = [Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
    $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($codeSigningOid))
    if (-not $chain.Build($certificate)) {
        $detail = ($chain.ChainStatus | ForEach-Object Status) -join ', '
        throw "The production signing certificate chain is not trusted for code signing: $detail"
    }
}
finally { $chain.Dispose() }

$signtoolCommand = Get-Command signtool.exe -ErrorAction SilentlyContinue
if ($signtoolCommand) { $signtool = $signtoolCommand.Source }
else {
    $candidate = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object FullName -Match '\\x64\\' | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $candidate) { throw 'signtool.exe was not found.' }
    $signtool = $candidate.FullName
}

$payloadRequired = @(
    'Hal9000.Peb.Core.exe', 'Hal9000.Peb.Helper.exe', 'Hal9000.Peb.ApprovalUi.exe',
    'Hal9000.Peb.ClaudeCodeBridge.exe', 'Hal9000.Peb.SecureOperations.exe',
    'Hal9000.Peb.Authenticode.dll', 'Hal9000.Peb.Client.dll', 'Hal9000.Peb.Contracts.dll'
)
if (Test-Path -LiteralPath (Join-Path $InputDirectory 'Hal9000.Peb.DemoClient.exe')) {
    throw 'DemoClient is development-only and must not enter a production package.'
}

if ($SigningStage -eq 'Payload') {
    if (Test-Path -LiteralPath (Join-Path $InputDirectory 'Hal9000.Peb.Installer.exe')) {
        throw 'Installer must not exist during payload signing; it is built only after manifest finalization.'
    }
    $missing = @($payloadRequired | Where-Object { -not (Test-Path -LiteralPath (Join-Path $InputDirectory $_) -PathType Leaf) })
    if ($missing.Count) { throw "Production payload is incomplete. Missing: $($missing -join ', ')" }
    $targets = @(Get-ChildItem -LiteralPath $InputDirectory -File -Recurse |
        Where-Object { $_.Name -like 'Hal9000.Peb*.exe' -or $_.Name -like 'Hal9000.Peb*.dll' } |
        Sort-Object FullName | Select-Object -ExpandProperty FullName)
}
elseif ($SigningStage -eq 'Setup') {
    $setupPath = Join-Path $InputDirectory 'Praetorian-PEB-Setup.exe'
    if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
        throw 'The production Windows setup executable is missing.'
    }
    $targets = @($setupPath)
}
else {
    $installerPath = Join-Path $InputDirectory 'Hal9000.Peb.Installer.exe'
    if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
        throw 'The manifest-embedded single-file Installer is missing.'
    }
    $targets = @($installerPath)
}

$selectedThumbprint = $certificate.Thumbprint.Replace(' ', '').ToUpperInvariant()
$certArgs = @('/sha1', $selectedThumbprint)
foreach ($file in $targets) {
    & $signtool sign @certArgs /fd SHA256 /tr $TimestampUrl /td SHA256 /v $file
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for '$file' (exit $LASTEXITCODE)." }

    & $signtool verify /pa /all /v $file
    if ($LASTEXITCODE -ne 0) { throw "signtool verification failed for '$file' (exit $LASTEXITCODE)." }

    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        -not $signature.SignerCertificate -or -not $signature.TimeStamperCertificate) {
        throw "Authenticode verification or RFC 3161 timestamp evidence is missing for '$file'."
    }
    if ($signature.SignerCertificate.Thumbprint.Replace(' ', '').ToUpperInvariant() -ne $selectedThumbprint) {
        throw "The signed file '$file' does not carry the exact configured signer."
    }
}

Write-Host "$SigningStage signing complete: $($targets.Count) file(s) signed and independently verified."
