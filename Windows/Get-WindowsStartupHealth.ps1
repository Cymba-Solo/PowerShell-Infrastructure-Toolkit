#Requires -Version 5.1
<#
.SYNOPSIS
Reports boot time and automatic services that are not currently running.
.DESCRIPTION
Stopped automatic services are review candidates. Trigger-start and delayed
services can be stopped during normal operation.
.EXAMPLE
./Get-WindowsStartupHealth.ps1 -CimSession $session
#>
[CmdletBinding()]
param([Microsoft.Management.Infrastructure.CimSession[]]$CimSession)

$query = @{ ErrorAction = 'Stop' }
if ($PSBoundParameters.ContainsKey('CimSession')) { $query.CimSession = $CimSession }
$operatingSystems = @(Get-CimInstance @query -ClassName Win32_OperatingSystem)
$servicesByHost = @{}
$services = Get-CimInstance @query -ClassName Win32_Service -Filter "StartMode = 'Auto' AND State <> 'Running'"
foreach ($group in $services | Group-Object -Property SystemName) {
    $servicesByHost[$group.Name] = $group.Group
}

foreach ($os in $operatingSystems) {
    $services = @($servicesByHost[[string]$os.CSName] | Where-Object { $null -ne $_ } |
        Sort-Object Name | Select-Object Name, DisplayName, State, StartMode, ExitCode)
    [pscustomobject]@{
        ComputerName = $os.CSName
        LastBootTime = $os.LastBootUpTime
        AutomaticServicesNotRunning = $services
        AutomaticServicesNotRunningCount = $services.Count
    }
}
