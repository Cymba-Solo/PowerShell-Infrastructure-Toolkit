<#
.SYNOPSIS
Find noncritical Active Directory groups without explicit members.
.NOTES
Portfolio adaptation of supplied get-emptygroup.ps1; original authorship not established.
Read-only candidate discovery. Empty membership does not establish that deletion is safe:
primary-group membership, ACL references, applications and nesting require separate review.
#>
#Requires -Modules ActiveDirectory
[CmdletBinding()]
param([string]$SearchBase)
$parameters = @{
    Filter = '*'
    Properties = @('isCriticalSystemObject','Members')
    ErrorAction = 'Stop'
}
if ($SearchBase) { $parameters.SearchBase = $SearchBase }
Get-ADGroup @parameters | Where-Object {
    -not $_.isCriticalSystemObject -and @($_.Members).Count -eq 0
} | Select-Object Name, DistinguishedName, GroupScope, GroupCategory, SID
