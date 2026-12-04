#Requires -Modules DnsServer
<#
.SYNOPSIS
Inventory IPv4 DNS records and flag shared addresses and mixed aging states.
.NOTES
AI-assisted adaptation of supplied Untitled23.ps1; original authorship unverified.
Shared addresses may be intentional. Static/dynamic labels describe timestamps,
not the proven origin of a record. Reports contain sensitive infrastructure data.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ComputerName,
    [Parameter(Mandatory)][string[]]$ZoneName,
    [string]$HtmlPath
)
$records = foreach ($zone in $ZoneName) {
    Get-DnsServerResourceRecord -ComputerName $ComputerName -ZoneName $zone -RRType A -ErrorAction Stop |
        ForEach-Object {
            [pscustomobject]@{
                Zone = $zone
                HostName = $_.HostName
                Address = [string]$_.RecordData.IPv4Address
                AgingState = if ($null -eq $_.Timestamp -or $_.Timestamp -eq 0) { 'Static' } else { 'Timestamped' }
            }
        }
}
$inventory = @($records)
$report = foreach ($group in ($inventory | Group-Object Address)) {
    $states = @($group.Group.AgingState | Sort-Object -Unique)
    [pscustomobject]@{
        Address = $group.Name
        Count = $group.Count
        Names = (($group.Group | ForEach-Object { "$($_.HostName) [$($_.Zone)]" }) -join '; ')
        AgingStates = ($states -join ', ')
        ReviewSharedAddress = ($group.Count -gt 1)
        ReviewMixedAging = ($states.Count -gt 1)
    }
}
if ($HtmlPath) {
    $report | ConvertTo-Html -Title 'DNS infrastructure audit' -PreContent '<h1>DNS infrastructure audit</h1>' |
        Set-Content -LiteralPath $HtmlPath -Encoding UTF8 -ErrorAction Stop
}
$report
