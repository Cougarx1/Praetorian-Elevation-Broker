<#
.SYNOPSIS
  Builds the pinned, signed, manifest-bound HAL9000 PEB production release.

.DESCRIPTION
  Production release order is fixed: clean repository, locked restore, deterministic payload
  publish, payload signing, canonical manifest, manifest-embedded single-file Installer publish,
  Installer signing, exact manifest/inventory verification, archive, and sanitized provenance.
  DemoClient and detached CMS manifests are never production artifacts.
#>
param(
    [string]$OutputDirectory = "$PSScriptRoot\artifacts\production\HAL9000-PEB-win-x64",
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [Parameter(Mandatory)]
    [string]$SigningThumbprint,
    [string]$PublicCertificateDirectory,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
# Require the exact ceremony-bound production identity before invoking any signer.
# No caller-selected substitute identity is accepted.
$policySource = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'src/Hal9000.Peb.Installer/PublisherTransition.cs') -Raw
$successor = [regex]::Match($policySource, 'SuccessorPin = "([A-Fa-f0-9]{40})"').Groups[1].Value
if (-not $successor -or $SigningThumbprint.Replace(' ', '') -ine $successor) { throw 'Approved successor identity is not bound for this release.' }
if (-not $PublicCertificateDirectory) { throw 'Exact public hierarchy input is required.' }
$publicHierarchy = @{
    'praetorian-systems-code-signing-root-ca-01.cer' = '3CD65E699A9B59F4C811A31ECD6DF4C47DF41332F8316C94D0FB3ABA9E579BBE'
    'praetorian-systems-code-signing-issuing-ca-01.cer' = '112E9B0611951533151D92C41ADBF52D99CBBA593347D07459A9DD17D5640DD5'
}
foreach ($name in $publicHierarchy.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $PublicCertificateDirectory $name) -Algorithm SHA256).Hash -ne $publicHierarchy[$name]) {
        throw "Approved public certificate mismatch: $name"
    }
}
if ($Configuration -cne 'Release') { throw 'Production packaging permits only Configuration=Release.' }
if ($Runtime -cne 'win-x64') { throw 'Production packaging currently permits only Runtime=win-x64.' }
if ($SigningThumbprint.Replace(' ', '') -notmatch '^[0-9A-Fa-f]{40}$') {
    throw 'Production packaging requires an exact 40-hex signing certificate thumbprint.'
}

$legacyRuntimePath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'internal-build'))
$resolvedOutput = [IO.Path]::GetFullPath($OutputDirectory)
$productionArtifactRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'artifacts\production'))
if ($resolvedOutput.TrimEnd('\') -eq $legacyRuntimePath.TrimEnd('\')) {
    throw 'Refusing to package into internal-build: legacy services may still reference that path.'
}
$productionArtifactPrefix = $productionArtifactRoot.TrimEnd('\') + '\'
if (-not $resolvedOutput.StartsWith($productionArtifactPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Production package output must be a child of '$productionArtifactRoot'."
}

$dirty = git -C $PSScriptRoot status --porcelain
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Production packaging requires a clean committed worktree.' }
$sourceCommit = (git -C $PSScriptRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') {
    throw 'Could not resolve the exact source commit.'
}

$sdkVersion = (dotnet --version).Trim()
if ($LASTEXITCODE -ne 0 -or $sdkVersion -cne '10.0.405') {
    throw "Production packaging requires .NET SDK 10.0.405; found '$sdkVersion'."
}
$dotnetInfo = (dotnet --info) -join "`n"
if ($LASTEXITCODE -ne 0 -or $dotnetInfo -notmatch '(?ms)^Host:\s*\r?\n\s*Version:\s*([^\s]+)') {
    throw 'Could not determine the .NET host runtime version.'
}
$dotnetRuntimeVersion = $Matches[1]

$signtoolCommand = Get-Command signtool.exe -ErrorAction SilentlyContinue
if ($signtoolCommand) { $signtool = $signtoolCommand.Source }
else {
    $candidate = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object FullName -Match '\\x64\\' | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $candidate) { throw 'signtool.exe was not found.' }
    $signtool = $candidate.FullName
}
$signToolVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($signtool).FileVersion
$windowsSdkVersion = Split-Path (Split-Path (Split-Path $signtool -Parent) -Parent) -Leaf
if ([string]::IsNullOrWhiteSpace($signToolVersion) -or $windowsSdkVersion -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw 'Could not determine Windows SDK or SignTool provenance.'
}

$archivePath = "$resolvedOutput.zip"
$provenancePath = "$resolvedOutput.provenance.json"
foreach ($path in @($resolvedOutput, $archivePath, $provenancePath)) {
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
New-Item -ItemType Directory -Path $resolvedOutput -Force | Out-Null

Write-Host 'Restoring the exact dependency graph for win-x64...'
dotnet restore (Join-Path $PSScriptRoot 'HAL9000.PEB.sln') --locked-mode -r $Runtime
if ($LASTEXITCODE -ne 0) { throw "Locked restore failed (exit $LASTEXITCODE)." }

$commonBuildProperties = @(
    "-p:SourceRevisionId=$sourceCommit",
    "-p:RepositoryCommit=$sourceCommit",
    '-p:ContinuousIntegrationBuild=true',
    '-p:PebProductionBuild=true'
)
$payloadProjects = @(
    'Hal9000.Peb.Core',
    'Hal9000.Peb.Helper',
    'Hal9000.Peb.ApprovalUi',
    'Hal9000.Peb.ClaudeCodeBridge',
    'Hal9000.Peb.SecureOperations'
)
foreach ($project in $payloadProjects) {
    $csproj = Join-Path $PSScriptRoot "src\$project\$project.csproj"
    dotnet publish $csproj -c Release -r $Runtime --self-contained true --no-restore `
        -p:PublishSingleFile=false -o $resolvedOutput @commonBuildProperties
    if ($LASTEXITCODE -ne 0) { throw "Payload publish failed for $project (exit $LASTEXITCODE)." }
}

$configTemplate = Join-Path $PSScriptRoot 'internal-build\peb-config.template.json'
if (-not (Test-Path -LiteralPath $configTemplate -PathType Leaf)) {
    throw "Required production config template is missing: '$configTemplate'."
}
Copy-Item -LiteralPath $configTemplate -Destination $resolvedOutput
Get-ChildItem -LiteralPath $resolvedOutput -Filter '*.pdb' -File -Recurse | Remove-Item -Force

$runtimePacks = @(Get-ChildItem (Join-Path $PSScriptRoot 'src') -Filter project.assets.json -File -Recurse |
    ForEach-Object {
        $assets = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
        foreach ($framework in $assets.project.frameworks.PSObject.Properties.Value) {
            foreach ($dependency in @($framework.downloadDependencies)) {
                if ($dependency.name -match 'Runtime\.win-x64$') {
                    $bounds = ([string]$dependency.version).Trim('[', ']').Split(',')
                    if ($bounds.Count -ne 2 -or $bounds[0].Trim() -ne $bounds[1].Trim()) {
                        throw "Runtime pack '$($dependency.name)' is not resolved to one exact version."
                    }
                    $version = $bounds[0].Trim()
                    "$($dependency.name)/$version"
                }
            }
        }
    } | Sort-Object -Unique)
# The SDK host can be newer than the self-contained runtime. Check the resolved
# packs and application output before requesting any signing approval.
$servicingVersion = '10.0.16'
if ($runtimePacks -notcontains "Microsoft.NETCore.App.Runtime.win-x64/$servicingVersion" -or
    $runtimePacks -notcontains "Microsoft.WindowsDesktop.App.Runtime.win-x64/$servicingVersion" -or
    @($runtimePacks | Where-Object { !$_.EndsWith("/$servicingVersion") }).Count) {
    throw "Unexpected runtime packs for .NET $servicingVersion."
}
foreach ($project in $payloadProjects) {
    $config = Get-Content -LiteralPath (Join-Path $resolvedOutput "$project.runtimeconfig.json") -Raw | ConvertFrom-Json
    $frameworks = @($config.runtimeOptions.includedFrameworks)
    if ($frameworks.name -notcontains 'Microsoft.NETCore.App' -or
        @($frameworks | Where-Object { $_.version -cne $servicingVersion }).Count) {
        throw "Unexpected self-contained runtime in $project."
    }
}

& (Join-Path $PSScriptRoot 'signing\Sign-PebBinaries.ps1') `
    -InputDirectory $resolvedOutput -Thumbprint $SigningThumbprint `
    -TimestampUrl $TimestampUrl -SigningStage Payload
if ($LASTEXITCODE -ne 0) { throw "Production payload signing failed (exit $LASTEXITCODE)." }

[xml]$buildProps = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Directory.Build.props')
$packageVersion = [string]$buildProps.Project.PropertyGroup.Version
$firstPartyPayloads = @(
    'Hal9000.Peb.Core.exe', 'Hal9000.Peb.Helper.exe', 'Hal9000.Peb.ApprovalUi.exe',
    'Hal9000.Peb.ClaudeCodeBridge.exe', 'Hal9000.Peb.SecureOperations.exe',
    'Hal9000.Peb.Authenticode.dll', 'Hal9000.Peb.Client.dll', 'Hal9000.Peb.Contracts.dll'
)

$manifestEntries = @(Get-ChildItem -LiteralPath $resolvedOutput -File -Recurse |
    Sort-Object FullName |
    ForEach-Object {
        $entry = [ordered]@{
            path = [IO.Path]::GetRelativePath($resolvedOutput, $_.FullName).Replace('\', '/')
            sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            bytes = $_.Length
        }
        if ($_.Name -cin $firstPartyPayloads) {
            $productVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($_.FullName).ProductVersion
            if ([string]::IsNullOrWhiteSpace($productVersion)) {
                throw "First-party payload '$($_.Name)' has no product version."
            }
            $entry.productVersion = $productVersion.Split('+', 2)[0]
            if ($entry.productVersion -cne $packageVersion) {
                throw "First-party payload '$($_.Name)' has product version '$($entry.productVersion)', expected '$packageVersion'."
            }
        }
        $entry
    })
$manifest = [ordered]@{
    schemaVersion = 2
    packageVersion = $packageVersion
    sourceCommit = $sourceCommit
    build = [ordered]@{
        sdkVersion = $sdkVersion
        dotnetRuntimeVersion = $dotnetRuntimeVersion
        runtimePacks = @($runtimePacks)
        windowsSdkVersion = $windowsSdkVersion
        signToolVersion = $signToolVersion
        targetRid = $Runtime
        architecture = 'x64'
        configuration = $Configuration
        dependencyLockState = 'locked'
    }
    files = $manifestEntries
}
$manifestPath = Join-Path $resolvedOutput 'release-manifest.sha256.json'
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding utf8NoBOM

$installerProject = Join-Path $PSScriptRoot 'src\Hal9000.Peb.Installer\Hal9000.Peb.Installer.csproj'
$installerPublish = Join-Path $productionArtifactRoot ('.installer-publish-' + [Guid]::NewGuid().ToString('N'))
try {
    dotnet publish $installerProject -c Release -r $Runtime --self-contained true --no-restore `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:PebProductionInstallerBuild=true "-p:PebEmbeddedReleaseManifest=$manifestPath" `
        "-p:PebPinnedRootCertificate=$(Join-Path $PublicCertificateDirectory 'praetorian-systems-code-signing-root-ca-01.cer')" `
        "-p:PebPinnedIssuerCertificate=$(Join-Path $PublicCertificateDirectory 'praetorian-systems-code-signing-issuing-ca-01.cer')" `
        -o $installerPublish @commonBuildProperties
    if ($LASTEXITCODE -ne 0) { throw "Installer publish failed (exit $LASTEXITCODE)." }
    $singleFileInstaller = Join-Path $installerPublish 'Hal9000.Peb.Installer.exe'
    if (-not (Test-Path -LiteralPath $singleFileInstaller -PathType Leaf)) {
        throw 'The manifest-embedded single-file Installer was not produced.'
    }
    Copy-Item -LiteralPath $singleFileInstaller -Destination $resolvedOutput
}
finally {
    if (Test-Path -LiteralPath $installerPublish) {
        Remove-Item -LiteralPath $installerPublish -Recurse -Force
    }
}

& (Join-Path $PSScriptRoot 'signing\Sign-PebBinaries.ps1') `
    -InputDirectory $resolvedOutput -Thumbprint $SigningThumbprint `
    -TimestampUrl $TimestampUrl -SigningStage Installer
if ($LASTEXITCODE -ne 0) { throw "Production Installer signing failed (exit $LASTEXITCODE)." }

$installerPath = Join-Path $resolvedOutput 'Hal9000.Peb.Installer.exe'
& $installerPath --verify-release
if ($LASTEXITCODE -ne 0) { throw "Final authenticated package verification failed (exit $LASTEXITCODE)." }

Compress-Archive -LiteralPath $resolvedOutput -DestinationPath $archivePath -CompressionLevel Optimal
$packageSha256 = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
$manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
[ordered]@{
    schemaVersion = 1
    sourceCommit = $sourceCommit
    sdkVersion = $sdkVersion
    dotnetRuntimeVersion = $dotnetRuntimeVersion
    runtimePacks = @($runtimePacks)
    windowsSdkVersion = $windowsSdkVersion
    signToolVersion = $signToolVersion
    targetRid = $Runtime
    architecture = 'x64'
    configuration = $Configuration
    dependencyLockState = 'locked'
    manifestSha256 = $manifestSha256
    finalProductionPackage = [IO.Path]::GetFileName($archivePath)
    finalProductionPackageSha256 = $packageSha256
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $provenancePath -Encoding utf8NoBOM

Write-Host "Production release complete: $archivePath"
Write-Host "Final package SHA-256: $packageSha256"
