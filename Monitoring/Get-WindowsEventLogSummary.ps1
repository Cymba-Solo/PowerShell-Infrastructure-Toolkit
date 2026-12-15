#Requires -Version 5.1
<#
.SYNOPSIS
Returns recent Windows event metadata from an explicit log.
.DESCRIPTION
Filters at the event provider. Event message text stays out of the output.
.EXAMPLE
./Get-WindowsEventLogSummary.ps1 -LogName System -EventId 41,6008 -Since (Get-Date).AddDays(-7)
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$LogName = 'System',
    [ValidateNotNullOrEmpty()][string]$ComputerName,
    [ValidateRange(0, 65535)][int[]]$EventId,
    [datetime]$Since = (Get-Date).AddDays(-1),
    [ValidateRange(1, 10000)][int]$MaxEvents = 200
)

$filter = @{ LogName = $LogName; StartTime = $Since }
if ($EventId.Count -gt 0) { $filter.Id = $EventId }
$query = @{ FilterHashtable = $filter; MaxEvents = $MaxEvents; ErrorAction = 'Stop' }
if ($PSBoundParameters.ContainsKey('ComputerName')) { $query.ComputerName = $ComputerName }

try {
    Get-WinEvent @query | Select-Object MachineName, LogName, ProviderName, Id,
        LevelDisplayName, TimeCreated, RecordId
}
catch {
    if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'NoMatchingEventsFound') { throw }
}
