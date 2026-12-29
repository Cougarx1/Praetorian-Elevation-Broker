#Requires -Version 7.4
<# Export committed Git bytes, independent of the builder's working-tree line endings. #>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$commit = (git -C $repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$' -or (git -C $repo status --porcelain)) {
    throw 'Source export requires a clean committed checkout.'
}
$output = [IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $output) { throw 'Never overwrite a prior source archive.' }
git -C $repo -c core.autocrlf=false archive --format=zip "--output=$output" $commit
if ($LASTEXITCODE -ne 0) { throw 'Git archive failed.' }

# Compare every ZIP member to its raw Git blob, not to the converted checkout.
$expected = @{}
foreach ($line in (git -C $repo ls-tree -r $commit)) {
    if ($line -notmatch '^100(?:644|755) blob ([0-9a-f]{40})\t(.+)$') { throw 'Unsupported source tree entry.' }
    $expected.Add($Matches[2], $Matches[1])
}
if ($LASTEXITCODE -ne 0) { throw 'Git tree enumeration failed.' }
$zip = [IO.Compression.ZipFile]::OpenRead($output)
try {
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $zip.Entries) {
        if ($entry.FullName.EndsWith('/')) { continue }
        if (!$expected.ContainsKey($entry.FullName) -or !$seen.Add($entry.FullName)) { throw 'Unexpected or duplicate ZIP member.' }
        $psi = [Diagnostics.ProcessStartInfo]::new('git')
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        foreach ($argument in @('-C', $repo, 'cat-file', 'blob', $expected[$entry.FullName])) { $psi.ArgumentList.Add($argument) }
        $process = [Diagnostics.Process]::Start($psi)
        $blob = [IO.MemoryStream]::new()
        try {
            $process.StandardOutput.BaseStream.CopyTo($blob)
            $process.WaitForExit()
            if ($process.ExitCode -ne 0) { throw 'Git blob read failed.' }
            $stream = $entry.Open()
            try { $actual = [Security.Cryptography.SHA256]::HashData($stream) } finally { $stream.Dispose() }
            $blob.Position = 0
            $raw = [Security.Cryptography.SHA256]::HashData($blob)
            if ($entry.Length -ne $blob.Length -or [Convert]::ToHexString($actual) -ne [Convert]::ToHexString($raw)) {
                throw ('Archive differs from raw Git blob: ' + $entry.FullName)
            }
        } finally { $blob.Dispose(); $process.Dispose() }
    }
    if ($seen.Count -ne $expected.Count) { throw 'Source archive has missing members.' }
} finally { $zip.Dispose() }
[pscustomobject]@{ SourceCommit=$commit; Files=$expected.Count; RawGitBlobsVerified=$true; SHA256=(Get-FileHash -LiteralPath $output).Hash; Archive=$output }
