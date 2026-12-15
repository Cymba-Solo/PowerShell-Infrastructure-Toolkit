#Requires -Version 5.1
<#
.SYNOPSIS
Lists Windows directory access control entries.
.DESCRIPTION
Includes the root directory. Recursion is opt-in and skips reparse points.
Access control entries describe configured permissions. Effective access
also depends on group membership, share permissions, and access evaluation.
.EXAMPLE
./Get-FolderPermissionInventory.ps1 -LiteralPath 'C:\Example' -Recurse -ExplicitOnly |
    Export-Csv -LiteralPath './folder-permissions.csv' -NoTypeInformation
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LiteralPath,
    [switch]$Recurse,
    [switch]$ExplicitOnly
)

$root = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
if ($root -isnot [System.IO.DirectoryInfo]) { throw 'LiteralPath must name a filesystem directory.' }
if ($root.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw 'Choose a directory that is not a reparse point.'
}

$pending = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
$pending.Push($root)
while ($pending.Count -gt 0) {
    $folder = $pending.Pop()
    try {
        $acl = Get-Acl -LiteralPath $folder.FullName -ErrorAction Stop
    }
    catch {
        $PSCmdlet.WriteError($_)
        $acl = $null
    }
    if ($null -ne $acl) {
        foreach ($entry in $acl.Access) {
            if ($ExplicitOnly -and $entry.IsInherited) { continue }
            [pscustomobject]@{
                Path = $folder.FullName
                Owner = $acl.Owner
                Identity = $entry.IdentityReference.Value
                Rights = $entry.FileSystemRights.ToString()
                AccessType = $entry.AccessControlType.ToString()
                IsInherited = $entry.IsInherited
                InheritanceFlags = $entry.InheritanceFlags.ToString()
                PropagationFlags = $entry.PropagationFlags.ToString()
            }
        }
    }
    if ($Recurse) {
        foreach ($child in Get-ChildItem -LiteralPath $folder.FullName -Directory -Force) {
            if (-not ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                $pending.Push($child)
            }
        }
    }
}
