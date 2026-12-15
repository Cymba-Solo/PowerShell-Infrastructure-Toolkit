#Requires -Version 5.1
<#
.SYNOPSIS
Lists files older than the specified retention period.
.DESCRIPTION
Reports only. Recursion is opt-in and reparse points are skipped.
.EXAMPLE
./Get-FileRetentionCandidates.ps1 -LiteralPath 'C:\Example' -OlderThanDays 120 -Recurse
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LiteralPath,
    [ValidateRange(1, 36500)][int]$OlderThanDays = 120,
    [switch]$Recurse
)

$root = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
if ($root -isnot [System.IO.DirectoryInfo]) { throw 'LiteralPath must name a filesystem directory.' }
if ($root.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw 'Choose a directory that is not a reparse point.'
}

$cutoffUtc = [datetime]::UtcNow.AddDays(-$OlderThanDays)
$pending = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
$pending.Push($root)
while ($pending.Count -gt 0) {
    $folder = $pending.Pop()
    foreach ($item in Get-ChildItem -LiteralPath $folder.FullName -Force -ErrorAction Stop) {
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
        if ($item.PSIsContainer) {
            if ($Recurse) { $pending.Push($item) }
            continue
        }
        if ($item.LastWriteTimeUtc -lt $cutoffUtc) {
            [pscustomobject]@{
                Path = $item.FullName
                SizeBytes = $item.Length
                LastWriteTimeUtc = $item.LastWriteTimeUtc
                CutoffUtc = $cutoffUtc
            }
        }
    }
}
