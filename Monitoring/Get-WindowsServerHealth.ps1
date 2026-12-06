#Requires -Version 5.1
<#
.SYNOPSIS
Read-only multi-server CIM and bounded event-log health assessment.
.NOTES
Independent AI-assisted implementation commissioned by J.C. Glover.
Supplied legacy health script credited Martin; identity unverified.
Requires authorized CIM and remote Windows event-log access. Integration testing pending.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string[]]$ComputerName,[ValidateRange(1,168)][int]$Hours=24,[ValidateRange(1,1000)][int]$MaxEvents=100)
foreach($computer in $ComputerName){
    $session=$null
    try {
        $session=New-CimSession -ComputerName $computer -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -CimSession $session -ErrorAction Stop
        $cpu=@(Get-CimInstance Win32_Processor -CimSession $session -ErrorAction Stop)
        $disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -CimSession $session -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{Drive=$_.DeviceID;SizeBytes=$_.Size;FreeBytes=$_.FreeSpace;FreePercent=if($_.Size -gt 0){[math]::Round(100*$_.FreeSpace/$_.Size,2)}}
        })
        [pscustomobject]@{Computer=$computer;Check='System';Status='Collected';Data=[pscustomobject]@{OS=$os.Caption;UptimeHours=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalHours,2);FreeMemoryKiB=$os.FreePhysicalMemory;TotalMemoryKiB=$os.TotalVisibleMemorySize;CpuLoadPercent=($cpu|Measure-Object LoadPercentage -Average).Average;Disks=$disks};Error=$null}
    } catch {
        [pscustomobject]@{Computer=$computer;Check='System';Status='Failed';Data=$null;Error=$_.Exception.Message}
    } finally { if($session){Remove-CimSession $session} }
    try {
        $events=@(Get-WinEvent -ComputerName $computer -FilterHashtable @{LogName='System';Level=1,2;StartTime=(Get-Date).AddHours(-$Hours)} -MaxEvents $MaxEvents -ErrorAction Stop | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName)
        [pscustomobject]@{Computer=$computer;Check='SystemEvents';Status='Collected';Data=$events;Error=$null}
    } catch {
        $status=if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){'NoMatchingEvents'}else{'Failed'}
        [pscustomobject]@{Computer=$computer;Check='SystemEvents';Status=$status;Data=@();Error=if($status -eq 'Failed'){$_.Exception.Message}}
    }
}
