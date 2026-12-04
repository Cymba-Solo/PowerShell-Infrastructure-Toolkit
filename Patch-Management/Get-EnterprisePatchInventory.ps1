<#
.SYNOPSIS
Collect Windows QFE hotfix inventory across explicitly selected hosts.
.NOTES
AI-assisted adaptation of supplied get-hotfix-list-server.ps1; original authorship unverified.
Get-HotFix does not enumerate every update type or establish compliance.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$ComputerName,
    [ValidateRange(1,10000)][int]$Latest = 10
)
foreach ($computer in $ComputerName) {
    try {
        Get-HotFix -ComputerName $computer -ErrorAction Stop |
            Sort-Object InstalledOn -Descending |
            Select-Object -First $Latest |
            ForEach-Object {
                [pscustomobject]@{
                    ComputerName = $computer
                    HotFixID = $_.HotFixID
                    Description = $_.Description
                    InstalledOn = $_.InstalledOn
                    InstalledBy = $_.InstalledBy
                    Status = 'Collected'
                }
            }
    } catch {
        [pscustomobject]@{ComputerName=$computer;HotFixID=$null;Description=$null;InstalledOn=$null;InstalledBy=$null;Status="Collection failed: $_"}
    }
}
