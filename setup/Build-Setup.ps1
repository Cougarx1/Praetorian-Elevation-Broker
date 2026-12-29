#Requires -Version 7.4
<# Builds an unsigned setup for the governed Setup signing stage. Never installs PEB. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][string]$RuntimeInstaller,
    [Parameter(Mandatory)][string]$PublicCertificateDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$commit = (git -C $repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$' -or (git -C $repo status --porcelain)) {
    throw 'Setup packaging requires a clean committed worktree.'
}
if ((dotnet --version).Trim() -ne '10.0.405') { throw 'Use the pinned .NET SDK 10.0.405.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
$prefix = [IO.Path]::GetFullPath((Join-Path $repo 'artifacts\production')).TrimEnd('\') + '\'
if (-not $output.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)) {
    throw 'Use a new output directory inside this worktree artifacts\production directory. Existing candidates are never overwritten.'
}
$payload = [IO.Path]::GetFullPath($PayloadDirectory)
$policySource = Get-Content -LiteralPath (Join-Path $repo 'src/Hal9000.Peb.Installer/PublisherTransition.cs') -Raw
$signer = [regex]::Match($policySource, 'SuccessorPin = "([A-Fa-f0-9]{40})"').Groups[1].Value
if (-not $signer) { throw 'Approved successor identity is not bound; this branch is unsigned engineering only.' }
$installer = Join-Path $payload 'Hal9000.Peb.Installer.exe'
$signature = Get-AuthenticodeSignature -LiteralPath $installer
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $signer -or -not $signature.TimeStamperCertificate) {
    throw 'The embedded production installer must already have its valid, timestamped Praetorian signature.'
}
& $installer --verify-release
if ($LASTEXITCODE -ne 0) { throw 'Production payload verification failed.' }
$release = Get-Content -LiteralPath (Join-Path $payload 'release-manifest.sha256.json') -Raw | ConvertFrom-Json
if ($release.sourceCommit -ne $commit -or $release.packageVersion -ne '1.2.5') { throw 'Payload and setup must originate from this exact 1.2.5 commit.' }
$runtime = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'runtime-package.json') -Raw | ConvertFrom-Json
if ((Get-FileHash -LiteralPath $RuntimeInstaller -Algorithm SHA512).Hash -ne $runtime.hash) { throw 'Microsoft runtime does not match the official pinned SHA-512.' }
$signature = Get-AuthenticodeSignature -LiteralPath $RuntimeInstaller
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)' -or -not $signature.TimeStamperCertificate) {
    throw 'Microsoft runtime signature/timestamp is invalid.'
}
$certificates = [ordered]@{
    'praetorian-systems-code-signing-root-ca-01.cer' = '3CD65E699A9B59F4C811A31ECD6DF4C47DF41332F8316C94D0FB3ABA9E579BBE'
    'praetorian-systems-code-signing-issuing-ca-01.cer' = '112E9B0611951533151D92C41ADBF52D99CBBA593347D07459A9DD17D5640DD5'
}
foreach ($name in $certificates.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $PublicCertificateDirectory $name)).Hash -ne $certificates[$name]) { throw "Approved public certificate mismatch: $name" }
}
New-Item -ItemType Directory -Path $output | Out-Null
$bundleRoot = New-Item -ItemType Directory -Path (Join-Path $output 'bundle-input')
$payloadOut = New-Item -ItemType Directory -Path (Join-Path $bundleRoot 'payload')
foreach ($file in Get-ChildItem -LiteralPath $payload -File -Recurse) {
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Payload reparse points are prohibited.' }
    $relative = [IO.Path]::GetRelativePath($payload, $file.FullName)
    if ($relative -match '(?i)(\.pfx$|\.p12$|\.key$|\.dpapi$|\.cer$|\.pem$|audit\.jsonl$|peb-config\.json$)') { throw 'Private/state/certificate material is prohibited in the runtime payload.' }
    $destination = Join-Path $payloadOut $relative
    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
    Copy-Item -LiteralPath $file.FullName -Destination $destination
}
foreach ($name in $certificates.Keys) { Copy-Item -LiteralPath (Join-Path $PublicCertificateDirectory $name) -Destination $bundleRoot }
Copy-Item -LiteralPath $RuntimeInstaller -Destination (Join-Path $bundleRoot 'windowsdesktop-runtime-win-x64.exe')
$notices = @(
    'DOTNET-WINDOWSDESKTOP-LICENSE.txt', 'DOTNET-CORE-LICENSE.txt', 'DOTNET-DEPENDENCY-LICENSE.txt',
    'DOTNET-WINDOWS-LICENSE-INFORMATION.md', 'DOTNET-LIBRARY-LICENSE.txt', 'WINDOWS-SDK-LICENSE.txt',
    'DOTNET-THIRD-PARTY-NOTICES.txt', 'DOTNET-DEPENDENCY-THIRD-PARTY-NOTICES.txt'
)
foreach ($name in $notices) {
    if ((Get-Item -LiteralPath (Join-Path $PSScriptRoot $name)).Length -eq 0) { throw "Empty component notice: $name" }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $bundleRoot
}
$files = @(Get-ChildItem -LiteralPath $bundleRoot -File -Recurse | Sort-Object FullName | ForEach-Object {
    [ordered]@{ path=[IO.Path]::GetRelativePath($bundleRoot.FullName,$_.FullName).Replace('\','/'); bytes=$_.Length; sha256=(Get-FileHash -LiteralPath $_.FullName).Hash }
})
$zip = Join-Path $output 'bundle.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($bundleRoot.FullName, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
$manifest = Join-Path $output 'setup-manifest.json'
[ordered]@{version='1.2.5';sourceCommit=$commit;bundleSha256=(Get-FileHash -LiteralPath $zip).Hash;files=$files} |
    ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifest -Encoding utf8NoBOM
$publish = Join-Path $output 'publish'
dotnet publish (Join-Path $repo 'src\Praetorian.Peb.Setup\Praetorian.Peb.Setup.csproj') -c Release -r win-x64 --self-contained true --no-restore `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
    -p:DebugType=None -p:DebugSymbols=false -p:PebProductionBuild=true -p:PebProductionSetupBuild=true `
    "-p:SourceRevisionId=$commit" "-p:RepositoryCommit=$commit" "-p:PebSetupBundle=$zip" "-p:PebSetupManifest=$manifest" `
    "-p:PebEmbeddedReleaseManifest=$(Join-Path $payload 'release-manifest.sha256.json')" `
    "-p:PebPinnedRootCertificate=$(Join-Path $PublicCertificateDirectory 'praetorian-systems-code-signing-root-ca-01.cer')" `
    "-p:PebPinnedIssuerCertificate=$(Join-Path $PublicCertificateDirectory 'praetorian-systems-code-signing-issuing-ca-01.cer')" -o $publish
if ($LASTEXITCODE -ne 0) { throw 'Setup publish failed.' }
$exe = Join-Path $publish 'Praetorian-PEB-Setup.exe'
if (@(Get-ChildItem -LiteralPath $publish -File).Count -ne 1 -or -not (Test-Path -LiteralPath $exe)) { throw 'Expected exactly one self-contained setup executable.' }
[ordered]@{stage='UnsignedSetup';version='1.2.5';sourceCommit=$commit;setup=$exe;unsignedSha256=(Get-FileHash -LiteralPath $exe).Hash;runtimeSha512=$runtime.hash;bundleSha256=(Get-FileHash -LiteralPath $zip).Hash;files=$files.Count} |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'build-receipt.json')
Write-Host "Setup prepared for the existing governed signer: $exe"
