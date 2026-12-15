#Requires -Version 5.1
<#
.SYNOPSIS
Lists fixed logical disks and their free space.
.EXAMPLE
./Get-LogicalDiskInventory.ps1 -CimSession $session
#>
[CmdletBinding()]
param([Microsoft.Management.Infrastructure.CimSession[]]$CimSession)

$query = @{ ClassName = 'Win32_LogicalDisk'; Filter = 'DriveType = 3'; ErrorAction = 'Stop' }
if ($PSBoundParameters.ContainsKey('CimSession')) { $query.CimSession = $CimSession }

foreach ($disk in Get-CimInstance @query) {
    $percentFree = $null
    if ($null -ne $disk.FreeSpace -and $disk.Size -gt 0) {
        $percentFree = [math]::Round(100 * $disk.FreeSpace / $disk.Size, 2)
    }
    [pscustomobject]@{
        ComputerName = $disk.SystemName
        Drive = $disk.DeviceID
        Label = $disk.VolumeName
        FileSystem = $disk.FileSystem
        CapacityBytes = $disk.Size
        FreeBytes = $disk.FreeSpace
        PercentFree = $percentFree
    }
}
