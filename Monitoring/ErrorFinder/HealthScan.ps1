#Requires -Version 5.1
<#
.SYNOPSIS
Checks a Windows computer against the master health checklist and saves a color-coded report.
.DESCRIPTION
Read-only. Identifies the computer and its roles, runs the checks that apply, and gives each
one of seven results: Healthy, Warning, Critical, Unknown, Not applicable, Not tested, or
Collection failed. A check that could not run is never shown as healthy. Server role modules
that do not exist yet are listed as Not tested when the role is found.
ErrorFinder.ps1 must be in the same folder. To trace one problem to its cause, use that script.
.PARAMETER Area
Run only these checklist areas, by number from 1 to 33.
.PARAMETER Offline
Skip checks that use the network.
.PARAMETER Endpoint
Systems that this computer depends on, as host:port. Each is tested for a connection.
.PARAMETER BaselinePath
Compare with the JSON file from an earlier scan and show what changed.
.PARAMETER OutputFolder
Where to save the HTML and JSON reports. The default is the folder that holds this script.
.PARAMETER AsObject
Return the result and save nothing.
.EXAMPLE
.\HealthScan.ps1
.EXAMPLE
.\HealthScan.ps1 -BaselinePath .\HealthScan-20261215-170000.json -Endpoint fileserver:445
#>
[CmdletBinding()]
param(
    [ValidateRange(1,33)][int[]]$Area,
    [switch]$Offline,
    [ValidatePattern('^[A-Za-z0-9.-]+:\d{1,5}$')][string[]]$Endpoint,
    [string]$BaselinePath,
    [string]$OutputFolder,
    [switch]$AsObject
)

function New-Reading {
    # One check result. Value is the number used for trends.
    param([string]$Status,[string]$Actual,[string]$Expected,$Value,[string]$Evidence)
    [pscustomobject]@{Status=$Status;Actual=$Actual;Expected=$Expected;Value=$Value;Evidence=$Evidence}
}

function Count-Event {
    param([string]$Log,[int[]]$Id,[int]$Days,[string]$Provider)
    $batch = Get-EventBatch @{LogName=$Log;Id=$Id;StartTime=[datetime]::Now.AddDays(-$Days);EndTime=[datetime]::Now} 5000
    if ($batch.Status -eq 'Unavailable') { throw "The $Log log could not be read: $($batch.Detail)" }
    @($batch.Events | Where-Object { $_.ProviderName -match $Provider }).Count
}

function Test-Port {
    param([string]$Name,[int]$Port)
    $client = [Net.Sockets.TcpClient]::new()
    try { $client.ConnectAsync($Name,$Port).Wait(5000) -and $client.Connected } catch { $false } finally { $client.Dispose() }
}

function UpdateAnswer {
    param([string]$Question)
    $item = $facts.Updates.Answers | Where-Object Question -eq $Question | Select-Object -First 1
    if (-not $item) { throw 'Update information could not be read.' }
    $status = switch ($item.Answer) { 'Yes' { 'Healthy' } 'No' { 'Critical' } 'Unknown' { 'Unknown' } 'None found' { 'Warning' } default { 'Healthy' } }
    $value = $null
    if ($item.Answer -match '^\d{4}-\d\d-\d\d$') {
        $value = [int]([datetime]::Now - [datetime]::ParseExact($item.Answer,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture)).TotalDays
        $status = if ($value -gt 60) { 'Critical' } elseif ($value -gt 35) { 'Warning' } else { 'Healthy' }
    }
    New-Reading $status "$($item.Answer). $($item.Detail)" 'Yes, or updated within 35 days' $value
}

function Get-CheckArea {
    @{1='Operating system';2='CPU';3='Memory';4='Storage';5='Event logs';6='Services';7='Network';8='DNS';9='Active Directory';10='Security'
        11='Updates and patches';12='Hardware';13='Drivers';14='Processes and applications';15='Scheduled tasks';16='Time';17='Certificates';18='Group Policy'
        19='User profiles';20='Backup and recovery';21='Firewall and ports';22='Virtualization';23='Failover cluster';24='File server';25='DHCP server'
        26='IIS web server';27='SQL Server';28='Remote management';29='Configuration and compliance';30='Baseline and trends';31='Dependencies';32='Scanner integrity';33='Specialized roles'}
}

function Get-RoleModule {
    # Roles with no diagnostic module yet. They must never look healthy when the role is present.
    @(
        @{Area=9;Name='Domain controller';Service='NTDS'},@{Area=8;Name='DNS server';Service='DNS'},@{Area=22;Name='Hyper-V host';Service='vmms'}
        @{Area=23;Name='Failover cluster';Service='ClusSvc'},@{Area=25;Name='DHCP server';Service='DHCPServer'},@{Area=26;Name='IIS web server';Service='W3SVC'}
        @{Area=27;Name='SQL Server';Service='MSSQL*'},@{Area=24;Name='DFS replication file server';Service='DFSR'},@{Area=33;Name='Update server (WSUS)';Service='WsusService'}
        @{Area=33;Name='Certificate authority';Service='CertSvc'},@{Area=33;Name='Network Policy Server';Service='IAS'},@{Area=33;Name='Remote Desktop broker';Service='Tssdis'}
        @{Area=33;Name='Azure Arc agent';Service='himds'},@{Area=33;Name='Message Queuing';Service='MSMQ'},@{Area=33;Name='Defender for Endpoint';Service='Sense'}
    )
}

function Get-HealthCheckList {
    @(
        @{Id='OS-01';Area=1;Name='Windows version';Admin=$false;Online=$false;Source='CIM'
          Fix='';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
New-Reading Healthy "$($os.Caption) $($v.DisplayVersion), build $($v.CurrentBuild).$($v.UBR), $($os.OSArchitecture)" 'Recorded for reference'
          }}
        @{Id='OS-02';Area=1;Name='Time since last start';Admin=$false;Online=$false;Source='CIM'
          Fix='Choose Restart, not Shut down. Shut down can leave part of Windows running for a faster start.';Risk='Low';Undo='Not needed';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$days = [Math]::Round(([datetime]::Now - (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime).TotalDays,1)
New-Reading $(if ($days -gt 30) { 'Warning' } else { 'Healthy' }) "$days days" '30 days or less' $days
          }}
        @{Id='OS-03';Area=1;Name='Windows activation';Admin=$false;Online=$false;Source='CIM'
          Fix='Open Settings, System, Activation.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$item = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop | Select-Object -First 1
if (-not $item) { return New-Reading Unknown 'No license record found' 'Activated' }
New-Reading $(if ($item.LicenseStatus -eq 1) { 'Healthy' } else { 'Warning' }) "License status $($item.LicenseStatus)" '1 (activated)'
          }}
        @{Id='OS-04';Area=1;Name='Windows component store';Admin=$true;Online=$false;Source='DISM, check only'
          Fix='Back up, then run: DISM /Online /Cleanup-Image /RestoreHealth';Risk='Medium';Undo='No';Approval='Yes';Link='https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image';Verify='Run this scan again.'
          Run={
$state = [string](Repair-WindowsImage -Online -CheckHealth -ErrorAction Stop).ImageHealthState
New-Reading $(if ($state -eq 'Healthy') { 'Healthy' } elseif ($state -eq 'Repairable') { 'Critical' } elseif ($state) { 'Critical' } else { 'Unknown' }) $state 'Healthy'
          }}
        @{Id='OS-05';Area=1;Name='Unclean restarts and stop errors, 30 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Run ErrorFinder.ps1 -Symptom ''unexpected restart'' with the time it happened.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart';Verify='Run this scan again.'
          Run={
# One bad restart writes several events, so take the largest count instead of the sum.
$n = (@((Count-Event System @(41) 30 '^Microsoft-Windows-Kernel-Power$'),(Count-Event System @(6008) 30 '^EventLog$'),(Count-Event System @(1001) 30 '^Microsoft-Windows-WER-SystemErrorReporting$')) | Measure-Object -Maximum).Maximum
New-Reading $(if ($n -ge 3) { 'Critical' } elseif ($n) { 'Warning' } else { 'Healthy' }) "$n event(s)" '0' $n
          }}
        @{Id='OS-06';Area=1;Name='Windows reliability score';Admin=$false;Online=$false;Source='CIM'
          Fix='Open Reliability Monitor (perfmon /rel) and read the red entries.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$m = Get-CimInstance Win32_ReliabilityStabilityMetrics -ErrorAction Stop | Sort-Object TimeGenerated -Descending | Select-Object -First 1
if (-not $m) { return New-Reading Unknown 'No score is recorded' '5 or higher' }
$score = [Math]::Round([double]$m.SystemStabilityIndex,1)
New-Reading $(if ($score -lt 3) { 'Critical' } elseif ($score -lt 5) { 'Warning' } else { 'Healthy' }) "$score of 10" '5 or higher' $score
          }}
        @{Id='CPU-01';Area=2;Name='CPU load';Admin=$false;Online=$false;Source='CIM'
          Fix='Check the busiest program listed in the evidence.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$f = $facts.Hardware
if ($null -eq $f.CpuLoad) { throw 'CPU load could not be read.' }
New-Reading $(if ($f.CpuLoad -ge 90) { 'Critical' } elseif ($f.CpuLoad -ge 75) { 'Warning' } else { 'Healthy' }) "$($f.CpuLoad)% over about 5 seconds" 'Below 75%' $f.CpuLoad (@($f.TopCpu | ForEach-Object { "$($_.Name) $($_.Value)%" }) -join ', ')
          }}
        @{Id='CPU-02';Area=2;Name='Work waiting for the CPU';Admin=$false;Online=$false;Source='CIM'
          Fix='Run the scan again while the computer is slow to confirm it lasts.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$q = [int](Get-CimInstance Win32_PerfFormattedData_PerfOS_System -ErrorAction Stop).ProcessorQueueLength
$limit = 2 * [Environment]::ProcessorCount
New-Reading $(if ($q -gt $limit) { 'Warning' } else { 'Healthy' }) "$q waiting" "$limit or fewer" $q
          }}
        @{Id='CPU-03';Area=2;Name='CPU slowed by firmware or heat, 7 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Check cooling, power settings, and firmware updates.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(37) 7 '^Microsoft-Windows-Kernel-Processor-Power$'
New-Reading $(if ($n) { 'Warning' } else { 'Healthy' }) "$n event(s)" '0' $n
          }}
        @{Id='MEM-01';Area=3;Name='RAM and memory commitment';Admin=$false;Online=$false;Source='CIM'
          Fix='Close or update the largest program, then compare again.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$f = $facts.Hardware
if ($null -eq $f.MemoryUsed) { throw 'Memory use could not be read.' }
$worst = [Math]::Max([int]$f.MemoryUsed,[int]$f.CommitUsed)
New-Reading $(if ($worst -ge 90) { 'Critical' } elseif ($worst -ge 80) { 'Warning' } else { 'Healthy' }) "RAM $($f.MemoryUsed)%, commitment $($f.CommitUsed)% of limit" 'Below 80%' $worst (@($f.TopMemory | ForEach-Object { "$($_.Name) $($_.Value) GB" }) -join ', ')
          }}
        @{Id='MEM-02';Area=3;Name='Page file use';Admin=$false;Online=$false;Source='CIM'
          Fix='Let Windows manage the page file size.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$p = @(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop)
if (-not $p.Count) { return New-Reading Warning 'No page file' 'A page file is present' }
$use = [int](100 * ($p | Measure-Object CurrentUsage -Sum).Sum / [Math]::Max(1,($p | Measure-Object AllocatedBaseSize -Sum).Sum))
New-Reading $(if ($use -ge 80) { 'Warning' } else { 'Healthy' }) "$use%" 'Below 80%' $use
          }}
        @{Id='MEM-03';Area=3;Name='Out-of-memory warnings, 30 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Open the event to see which program used the memory.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(2004) 30 '^Microsoft-Windows-Resource-Exhaustion-Detector$'
New-Reading $(if ($n) { 'Warning' } else { 'Healthy' }) "$n event(s)" '0' $n
          }}
        @{Id='DISK-01';Area=4;Name='Free space on every drive';Admin=$false;Online=$false;Source='CIM'
          Fix='Use Settings, System, Storage to review large files before deleting anything.';Risk='Medium';Undo='No';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$v = @($facts.Hardware.Volumes)
if (-not $v.Count) { throw 'No fixed drive could be read.' }
$low = ($v | Measure-Object FreePercent -Minimum).Minimum
New-Reading $(if ($low -lt 5) { 'Critical' } elseif ($low -lt 15) { 'Warning' } else { 'Healthy' }) (@($v | ForEach-Object { "$($_.Name) $($_.FreePercent)% free ($($_.FreeGB) GB)" }) -join ', ') '15% or more free' $low
          }}
        @{Id='DISK-02';Area=4;Name='File system health';Admin=$false;Online=$false;Source='CIM'
          Fix='Back up first, then run chkdsk with no switches, which only reads.';Risk='Medium';Undo='Yes';Approval='Yes';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors';Verify='Run this scan again.'
          Run={
$v = @($facts.Hardware.Volumes)
$bad = @($v | Where-Object { $_.Health -notin 'Healthy','Unknown' })
$none = @($v | Where-Object { $_.Health -eq 'Unknown' })
New-Reading $(if ($bad.Count) { 'Critical' } elseif (-not $v.Count -or $none.Count) { 'Unknown' } else { 'Healthy' }) (@($v | ForEach-Object { "$($_.Name) $($_.Health)" }) -join ', ') 'Healthy'
          }}
        @{Id='DISK-03';Area=4;Name='Physical disk health';Admin=$false;Online=$false;Source='CIM'
          Fix='Back up your files now, then run the disk maker test.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors';Verify='Run this scan again.'
          Run={
$d = @($facts.Hardware.Disks)
if (-not $d.Count) { throw 'Disk health could not be read.' }
$bad = @($d | Where-Object { $_.Health -ne 'Healthy' -or ([long]$_.ReadErrors + [long]$_.WriteErrors) -gt 0 })
New-Reading $(if ($bad.Count) { 'Critical' } else { 'Healthy' }) (@($d | ForEach-Object { "$($_.Name): $($_.Health), wear $(if ($null -ne $_.Wear) { "$($_.Wear)%" } else { 'not shown' })" }) -join '; ') 'Healthy, no uncorrected errors' $bad.Count $(if (-not $elevated) { 'Error counters were not read. They need administrator rights.' })
          }}
        @{Id='DISK-04';Area=4;Name='Disk errors, resets and timeouts, 30 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Back up, then check the drive, cable, and storage driver.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(7,11,15,51,52,55,129,153,157) 30 '^(disk|Ntfs|Microsoft-Windows-Ntfs|stor|iaStor|storahci|stornvme|UASPStor)'
New-Reading $(if ($n -ge 10) { 'Critical' } elseif ($n) { 'Warning' } else { 'Healthy' }) "$n event(s)" '0' $n
          }}
        @{Id='LOG-01';Area=5;Name='Critical events, 7 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Run ErrorFinder.ps1 with the time of the event.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$n = 0
foreach ($log in 'System','Application') {
    $b = Get-EventBatch @{LogName=$log;Level=@(1);StartTime=[datetime]::Now.AddDays(-7);EndTime=[datetime]::Now} 1000
    if ($b.Status -eq 'Unavailable') { throw $b.Detail }
    $n += $b.Events.Count
}
New-Reading $(if ($n) { 'Critical' } else { 'Healthy' }) "$n event(s)" '0' $n
          }}
        @{Id='LOG-02';Area=5;Name='Errors per day, last 7 days against all history';Admin=$false;Online=$false;Source='Event Log'
          Fix='Look up the most frequent source in the evidence.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$parts = @(); $status = 'Healthy'; $worst = 0
foreach ($t in $facts.Logs) {
    if ($t.Problem) { throw "$($t.Log): $($t.Problem)" }
    $span = [Math]::Max(1,([datetime]::Now - $(if ($t.Oldest) { $t.Oldest } else { [datetime]::Now })).TotalDays)
    $recent = $t.LastSevenDays / [Math]::Min(7,$span); $usual = $t.Count / $span
    $parts += "$($t.Log) $([Math]::Round($recent,1)) a day now, $([Math]::Round($usual,1)) usual, $($t.Count) in all"
    $worst = [Math]::Max($worst,$recent)
    if ($span -gt 10 -and $recent -gt 10 -and $recent -gt 2 * $usual) { $status = 'Warning' }
}
New-Reading $status ($parts -join '; ') 'No more than twice the usual rate' ([Math]::Round($worst,1)) (@($facts.Logs | ForEach-Object { $_.Sources | Select-Object -First 3 } | ForEach-Object { "$($_.Provider) $($_.EventId) x$($_.Count)" }) -join ', ')
          }}
        @{Id='LOG-03';Area=5;Name='Event logs cleared, 7 days';Admin=$true;Online=$false;Source='Event Log'
          Fix='Find out who cleared the log. If it was not you, treat it as a security concern.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(104) 7 '^Microsoft-Windows-Eventlog$'
$m = Count-Event Security @(1102) 7 '^Microsoft-Windows-Eventlog$'
New-Reading $(if ($n + $m) { 'Critical' } else { 'Healthy' }) "$($n + $m) event(s)" '0' ($n + $m)
          }}
        @{Id='SVC-01';Area=6;Name='Essential Windows services';Admin=$false;Online=$false;Source='CIM'
          Fix='Open Services, read the status, and check the System log before starting it.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$need = 'EventLog','Winmgmt','RpcSs','DcomLaunch','Dnscache','CryptSvc','Schedule','mpssvc','BFE','LSM','ProfSvc'
$all = @(Get-CimInstance Win32_Service -ErrorAction Stop)
$down = @($need | Where-Object { $n = $_; ($all | Where-Object Name -eq $n).State -ne 'Running' })
New-Reading $(if ($down.Count) { 'Critical' } else { 'Healthy' }) $(if ($down.Count) { "Not running: $($down -join ', ')" } else { 'All running' }) 'All running' $down.Count
          }}
        @{Id='SVC-02';Area=6;Name='Automatic services that failed';Admin=$false;Online=$false;Source='CIM'
          Fix='Decide whether you need each service before changing it. A stopped service is not always a fault.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$bad = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and $_.ExitCode -notin 0,1077 })
New-Reading $(if ($bad.Count) { 'Warning' } else { 'Healthy' }) "$($bad.Count) failed" '0' $bad.Count (@($bad | Select-Object -First 8 | ForEach-Object { "$($_.DisplayName) (code $($_.ExitCode))" }) -join ', ')
          }}
        @{Id='SVC-03';Area=6;Name='Service crashes, 7 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Ignore a single crash during shutdown. Update or repair a service that keeps crashing.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(7031,7034) 7 '^Service Control Manager$'
New-Reading $(if ($n -ge 5) { 'Critical' } elseif ($n) { 'Warning' } else { 'Healthy' }) "$n event(s)" '0' $n
          }}
        @{Id='NET-01';Area=7;Name='Connected network adapters';Admin=$false;Online=$false;Source='NetAdapter'
          Fix='Check the cable or Wi-Fi connection.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$up = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object Status -eq 'Up')
New-Reading $(if ($up.Count) { 'Healthy' } else { 'Critical' }) $(if ($up.Count) { @($up | ForEach-Object { "$($_.Name) at $($_.LinkSpeed)" }) -join ', ' } else { 'None connected' }) 'At least one' $up.Count
          }}
        @{Id='NET-02';Area=7;Name='Network address';Admin=$false;Online=$false;Source='NetTCPIP'
          Fix='Check the router or DHCP server.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$ip = @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.NetAdapter.Status -eq 'Up' })
$auto = @($ip | ForEach-Object { $_.IPv4Address } | Where-Object { $_.IPAddress -like '169.254.*' })
$gate = @($ip | Where-Object { $_.IPv4DefaultGateway -or $_.IPv6DefaultGateway })
New-Reading $(if (-not $gate.Count) { 'Critical' } elseif ($auto.Count) { 'Warning' } else { 'Healthy' }) "$($gate.Count) connection(s) with a gateway, $($auto.Count) with a self-assigned address" 'A gateway and no self-assigned address' $auto.Count
          }}
        @{Id='NET-03';Area=7;Name='Adapter errors';Admin=$false;Online=$false;Source='NetAdapter'
          Fix='Update the network driver and try another cable or access point.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$s = @(Get-NetAdapterStatistics -ErrorAction Stop)
$bad = [long]($s | Measure-Object ReceivedPacketErrors -Sum).Sum + [long]($s | Measure-Object OutboundPacketErrors -Sum).Sum
New-Reading $(if ($bad -gt 1000) { 'Warning' } else { 'Healthy' }) "$bad packet error(s) since start" '1000 or fewer' $bad
          }}
        @{Id='NET-04';Area=7;Name='Connection to Microsoft over HTTPS';Admin=$false;Online=$true;Source='TCP test'
          Fix='Check DNS first, then the firewall, proxy, or VPN.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$ok = Test-Port 'www.microsoft.com' 443
New-Reading $(if ($ok) { 'Healthy' } else { 'Critical' }) $(if ($ok) { 'Connected' } else { 'No connection' }) 'Connected' ([int](-not $ok))
          }}
        @{Id='DNS-01';Area=8;Name='Name lookups';Admin=$false;Online=$true;Source='DNS query'
          Fix='Compare with another DNS server before changing settings.';Risk='Low';Undo='Yes';Approval='Yes';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/troubleshoot-dns-client-resolution-issues';Verify='Run this scan again.'
          Run={
$w = [Diagnostics.Stopwatch]::StartNew()
$null = Resolve-DnsName 'www.microsoft.com' -DnsOnly -ErrorAction Stop
$ms = [int]$w.ElapsedMilliseconds
New-Reading $(if ($ms -gt 1000) { 'Warning' } else { 'Healthy' }) "Answered in $ms ms" '1000 ms or less' $ms
          }}
        @{Id='DNS-02';Area=8;Name='Name lookup timeouts, 7 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Check whether many names fail or only one. One name usually means that site is at fault.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/troubleshoot-dns-client-resolution-issues';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(1014) 7 '^Microsoft-Windows-DNS-Client$'
New-Reading $(if ($n -ge 20) { 'Warning' } else { 'Healthy' }) "$n event(s)" 'Fewer than 20' $n
          }}
        @{Id='AD-01';Area=9;Name='Trust with the domain';Admin=$true;Online=$true;Source='Secure channel'
          Fix='Check DNS, time, and domain controller access before repairing the trust.';Risk='Medium';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
if (-not $facts.Roles.Domain) { return New-Reading 'Not applicable' 'This computer is not in a domain' '' }
$ok = Test-ComputerSecureChannel -ErrorAction Stop
New-Reading $(if ($ok) { 'Healthy' } else { 'Critical' }) "$ok" 'True'
          }}
        @{Id='SEC-01';Area=10;Name='Antivirus protection';Admin=$false;Online=$false;Source='Defender'
          Fix='Open Windows Security, Virus and threat protection.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$m = Get-MpComputerStatus -ErrorAction Stop
if ([string]$m.AMRunningMode -match 'Passive|Not running') { return New-Reading Unknown "Microsoft Defender is in $($m.AMRunningMode) mode" 'Confirm your other antivirus is active' }
$age = [long]$m.AntivirusSignatureAge
New-Reading $(if (-not $m.RealTimeProtectionEnabled -or -not $m.AntivirusEnabled -or $age -gt 14) { 'Critical' } elseif ($age -gt 3) { 'Warning' } else { 'Healthy' }) "Real-time protection $($m.RealTimeProtectionEnabled), definitions $age day(s) old" 'On, 3 days old or less' $age
          }}
        @{Id='SEC-02';Area=10;Name='Tamper protection';Admin=$false;Online=$false;Source='Defender'
          Fix='Turn it on in Windows Security, Virus and threat protection settings.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$on = [bool](Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected
New-Reading $(if ($on) { 'Healthy' } else { 'Warning' }) $(if ($on) { 'On' } else { 'Off' }) 'On'
          }}
        @{Id='SEC-03';Area=10;Name='Windows Firewall';Admin=$false;Online=$false;Source='NetSecurity'
          Fix='Turn it on in Windows Security unless another firewall manages this computer.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$off = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { [string]$_.Enabled -ne 'True' })
New-Reading $(if ($off.Count) { 'Critical' } else { 'Healthy' }) $(if ($off.Count) { "Off: $(@($off | ForEach-Object Name) -join ', ')" } else { 'On for all profiles' }) 'On for all profiles' $off.Count
          }}
        @{Id='SEC-04';Area=10;Name='User Account Control';Admin=$false;Online=$false;Source='Registry'
          Fix='Turn on User Account Control and restart.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$on = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA -eq 1
New-Reading $(if ($on) { 'Healthy' } else { 'Critical' }) $(if ($on) { 'On' } else { 'Off' }) 'On'
          }}
        @{Id='SEC-05';Area=10;Name='Secure Boot';Admin=$true;Online=$false;Source='UEFI'
          Fix='Save your BitLocker recovery key before changing firmware settings.';Risk='High';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$on = Confirm-SecureBootUEFI -ErrorAction Stop
New-Reading $(if ($on) { 'Healthy' } else { 'Warning' }) $(if ($on) { 'On' } else { 'Off' }) 'On'
          }}
        @{Id='SEC-06';Area=10;Name='TPM security chip';Admin=$true;Online=$false;Source='TPM'
          Fix='Check firmware settings. Do not clear the TPM without your recovery keys.';Risk='High';Undo='No';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$t = Get-Tpm -ErrorAction Stop
New-Reading $(if ($t.TpmPresent -and $t.TpmReady) { 'Healthy' } else { 'Warning' }) "Present $($t.TpmPresent), ready $($t.TpmReady)" 'Present and ready'
          }}
        @{Id='SEC-07';Area=10;Name='Encryption of the Windows drive';Admin=$true;Online=$false;Source='BitLocker'
          Fix='Turn on device encryption and store the recovery key somewhere safe.';Risk='Medium';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$b = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
New-Reading $(if ([string]$b.ProtectionStatus -eq 'On') { 'Healthy' } else { 'Warning' }) "Protection $($b.ProtectionStatus)" 'On'
          }}
        @{Id='SEC-08';Area=10;Name='Old SMBv1 file sharing';Admin=$true;Online=$false;Source='SMB'
          Fix='Confirm no old device needs it, then turn it off.';Risk='Medium';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$on = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
New-Reading $(if ($on) { 'Critical' } else { 'Healthy' }) $(if ($on) { 'On' } else { 'Off' }) 'Off'
          }}
        @{Id='SEC-09';Area=10;Name='Administrator accounts';Admin=$false;Online=$false;Source='Local accounts'
          Fix='Review the members of the local Administrators group.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$n = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop).Count
New-Reading $(if ($n -gt 4) { 'Warning' } else { 'Healthy' }) "$n member(s)" '4 or fewer' $n
          }}
        @{Id='SEC-10';Area=10;Name='Guest account';Admin=$false;Online=$false;Source='Local accounts'
          Fix='Turn off the Guest account.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$g = Get-LocalUser -ErrorAction Stop | Where-Object { [string]$_.SID -like '*-501' } | Select-Object -First 1
New-Reading $(if ($g -and $g.Enabled) { 'Critical' } else { 'Healthy' }) $(if ($g -and $g.Enabled) { 'On' } else { 'Off' }) 'Off'
          }}
        @{Id='SEC-11';Area=10;Name='Remote Desktop';Admin=$false;Online=$false;Source='Registry'
          Fix='Turn it off if you do not use it.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$on = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections -eq 0
New-Reading $(if ($on) { 'Warning' } else { 'Healthy' }) $(if ($on) { 'Accepts connections' } else { 'Off' }) 'Off unless you use it'
          }}
        @{Id='SEC-12';Area=10;Name='Memory integrity';Admin=$false;Online=$false;Source='CIM'
          Fix='Check for incompatible drivers in Windows Security, Device security.';Risk='Medium';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$g = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard -ErrorAction Stop
New-Reading $(if ($g.SecurityServicesRunning -contains 2) { 'Healthy' } else { 'Warning' }) $(if ($g.SecurityServicesRunning -contains 2) { 'Running' } else { 'Not running' }) 'Running'
          }}
        @{Id='SEC-13';Area=10;Name='Failed sign-ins, 7 days';Admin=$true;Online=$false;Source='Event Log'
          Fix='Check whether they came from you, a saved password, or another computer.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event Security @(4625) 7 '^Microsoft-Windows-Security-Auditing$'
New-Reading $(if ($n -ge 100) { 'Critical' } elseif ($n -ge 20) { 'Warning' } else { 'Healthy' }) "$n event(s)" 'Fewer than 20' $n
          }}
        @{Id='SEC-14';Area=10;Name='New accounts, administrators and services, 7 days';Admin=$true;Online=$false;Source='Event Log'
          Fix='Confirm that you or your software made each change.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event Security @(4697,4720,4728,4732) 7 '^Microsoft-Windows-Security-Auditing$'
New-Reading $(if ($n) { 'Warning' } else { 'Healthy' }) "$n event(s)" '0, or changes you made' $n 'Windows records some of these only when auditing is on.'
          }}
        @{Id='SEC-15';Area=10;Name='Encryption methods that Windows Update needs';Admin=$false;Online=$false;Source='Registry'
          Fix='Run Fix-CipherPolicy.ps1, which first only shows the policy.';Risk='Low';Undo='Yes';Approval='Yes';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/troubleshoot-windows-update-error-0x80072efe-with-cipher-suite-configuration';Verify='Restart, then check for updates.'
          Run={
$p = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -ErrorAction SilentlyContinue).Functions
$from = if ($p) { 'policy' } else { 'Windows list' }
if (-not $p) { $p = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -ErrorAction Stop).Functions }
$list = @(Split-SuiteList $p)
if (-not $list.Count) { return New-Reading Unknown 'The list is empty' 'An ECDSA method' }
$have = @('TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384','TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256' | Where-Object { $_ -in $list })
New-Reading $(if ($have.Count) { 'Healthy' } else { 'Critical' }) "$($have.Count) of the 2 needed methods, $($list.Count) in the $from" 'At least 1 of 2' $have.Count
          }}
        @{Id='UPD-01';Area=11;Name='Windows security updates';Admin=$false;Online=$false;Source='Windows Update'
          Fix='Open Settings, Windows Update, and install what is offered.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/windows/release-health/';Verify='Run this scan again.'
          Run={
UpdateAnswer 'Is Windows patched?'
          }}
        @{Id='UPD-02';Area=11;Name='Last Windows update installed';Admin=$false;Online=$false;Source='Windows Update'
          Fix='Open Settings, Windows Update, Update history.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-errors';Verify='Run this scan again.'
          Run={
UpdateAnswer 'When was it last patched?'
          }}
        @{Id='UPD-03';Area=11;Name='Contact with the update service';Admin=$false;Online=$true;Source='Windows Update'
          Fix='Look up the error code before resetting anything.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-errors';Verify='Run this scan again.'
          Run={
UpdateAnswer 'Can it check for updates?'
          }}
        @{Id='UPD-04';Area=11;Name='.NET updates';Admin=$false;Online=$false;Source='Windows Update'
          Fix='Turn on updates for other Microsoft products in Windows Update, Advanced options.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-errors';Verify='Run this scan again.'
          Run={
UpdateAnswer 'When was .NET last updated?'
          }}
        @{Id='UPD-05';Area=11;Name='Microsoft Store update checks';Admin=$false;Online=$false;Source='Windows Update'
          Fix='Run wsreset.exe, then check the Store again.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-errors';Verify='Run this scan again.'
          Run={
if ($facts.StoreProblem) { throw "The Store log could not be read: $($facts.StoreProblem)" }
UpdateAnswer 'Are Store update checks working?'
          }}
        @{Id='UPD-06';Area=11;Name='Update services, policies, failures and restarts';Admin=$false;Online=$false;Source='Windows Update'
          Fix='Finish any pending restart first, then check for updates again.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-errors';Verify='Run this scan again.'
          Run={
$i = @($facts.Updates.Issues | Where-Object { $_.Text -match 'service is disabled|^Policy|paused|restart is needed|failed in the last' })
$gap = @($facts.Updates.Issues | Where-Object { $_.Text -like 'Could not read*' } | ForEach-Object Text) -join ' '
New-Reading $(if (@($i | Where-Object Level -in 'Critical','Error').Count) { 'Critical' } elseif ($i.Count) { 'Warning' } elseif ($gap) { 'Unknown' } else { 'Healthy' }) $(if ($i.Count) { @($i | ForEach-Object Text) -join ' ' } elseif ($gap) { $gap } else { 'None found' }) 'None' $i.Count $gap
          }}
        @{Id='HW-01';Area=12;Name='Hardware errors, 90 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Read the component in the WHEA-Logger event, then run the maker diagnostic.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$fatal = Count-Event System @(1,18,20) 90 '^Microsoft-Windows-WHEA-Logger$'
$fixed = Count-Event System @(17,19,47) 90 '^Microsoft-Windows-WHEA-Logger$'
New-Reading $(if ($fatal) { 'Critical' } elseif ($fixed) { 'Warning' } else { 'Healthy' }) "$fatal serious, $fixed corrected" '0' ($fatal + $fixed)
          }}
        @{Id='HW-02';Area=12;Name='Devices with a problem';Admin=$false;Online=$false;Source='CIM'
          Fix='Look up the code, then get the driver from the computer maker.';Risk='Low';Undo='Yes';Approval='Yes';Link='https://support.microsoft.com/en-us/kb/943104';Verify='Run this scan again.'
          Run={
$d = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' -ErrorAction Stop | Where-Object { $_.ConfigManagerErrorCode -notin 22,45 })
New-Reading $(if ($d.Count) { 'Warning' } else { 'Healthy' }) "$($d.Count) device(s)" '0' $d.Count (@($d | Select-Object -First 8 | ForEach-Object { "$($_.Name) (code $($_.ConfigManagerErrorCode))" }) -join ', ')
          }}
        @{Id='HW-03';Area=12;Name='Firmware version';Admin=$false;Online=$false;Source='CIM'
          Fix='Check the computer maker for a newer version. Keep power connected during a firmware update.';Risk='High';Undo='No';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$b = Get-CimInstance Win32_BIOS -ErrorAction Stop
$years = [Math]::Round(([datetime]::Now - $b.ReleaseDate).TotalDays / 365,1)
New-Reading $(if ($years -gt 3) { 'Warning' } else { 'Healthy' }) "$($b.Manufacturer) $($b.SMBIOSBIOSVersion), $years year(s) old" '3 years or newer' $years
          }}
        @{Id='HW-04';Area=12;Name='BIOS clock function, 30 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Look for a newer BIOS on the support page of the computer maker.';Risk='High';Undo='No';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(20,21) 30 '^Microsoft-Windows-HAL$'
$c = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
New-Reading $(if ($n) { 'Warning' } else { 'Healthy' }) "$n error(s) on $($c.Manufacturer) $($c.Model)" '0' $n
          }}
        @{Id='UPD-07';Area=11;Name='Support for this Windows version';Admin=$false;Online=$false;Source='Windows Update'
          Fix='Back up, then upgrade to Windows 11 version 26H2.';Risk='Medium';Undo='Yes';Approval='Yes';Link='https://learn.microsoft.com/windows/release-health/';Verify='Run this scan again.'
          Run={
if (-not @($facts.Updates.Answers | Where-Object Question -eq 'Is this Windows version supported?').Count) { return New-Reading Unknown 'This script only knows the dates for version 24H2' 'Supported' }
UpdateAnswer 'Is this Windows version supported?'
          }}
        @{Id='DRV-01';Area=13;Name='Unsigned drivers';Admin=$false;Online=$false;Source='CIM'
          Fix='Replace them with signed versions from the hardware maker.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$d = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object { $_.DeviceName -and $_.IsSigned -eq $false })
New-Reading $(if ($d.Count) { 'Warning' } else { 'Healthy' }) "$($d.Count) driver(s)" '0' $d.Count (@($d | Select-Object -First 8 | ForEach-Object DeviceName) -join ', ')
          }}
        @{Id='DRV-02';Area=13;Name='Driver load failures, 30 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Open the event to see the device, then update its driver.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event System @(219,7026) 30 '^(Microsoft-Windows-Kernel-PnP|Service Control Manager)$'
New-Reading $(if ($n -ge 5) { 'Warning' } else { 'Healthy' }) "$n event(s)" 'Fewer than 5' $n
          }}
        @{Id='APP-01';Area=14;Name='Application crashes and hangs, 7 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Run ErrorFinder.ps1 to see which application and module failed.';Risk='Low';Undo='Yes';Approval='No';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior';Verify='Run this scan again.'
          Run={
$n = Count-Event Application @(1000,1002,1023,1026) 7 '^(Application Error|Application Hang|\.NET Runtime)$'
New-Reading $(if ($n -ge 20) { 'Critical' } elseif ($n -ge 3) { 'Warning' } else { 'Healthy' }) "$n event(s)" 'Fewer than 3' $n
          }}
        @{Id='APP-02';Area=14;Name='Programs not responding or leaking handles';Admin=$false;Online=$false;Source='Processes'
          Fix='Save your work, then restart the listed program.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$p = @(Get-Process -ErrorAction Stop)
$stuck = @($p | Where-Object { $_.Responding -eq $false }); $leak = @($p | Where-Object { $_.HandleCount -gt 20000 -and $_.Id -ne 4 })
New-Reading $(if ($stuck.Count + $leak.Count) { 'Warning' } else { 'Healthy' }) "$($stuck.Count) not responding, $($leak.Count) with over 20,000 handles" '0' ($stuck.Count + $leak.Count) (@($stuck + $leak | ForEach-Object ProcessName | Sort-Object -Unique) -join ', ')
          }}
        @{Id='TASK-01';Area=15;Name='Scheduled tasks that failed';Admin=$false;Online=$false;Source='Task Scheduler'
          Fix='Check whether you need the task. Some Windows tasks end with a code and are still fine.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$bad = @(foreach ($t in (Get-ScheduledTask -ErrorAction Stop | Where-Object { [string]$_.State -ne 'Disabled' })) {
    $i = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
    if ($i -and $i.LastRunTime -gt [datetime]::Now.AddDays(-30) -and $i.LastTaskResult -notin 0,267008,267009,267010,267011,267014) { $t.TaskName }
})
New-Reading $(if ($bad.Count -gt 5) { 'Warning' } else { 'Healthy' }) "$($bad.Count) task(s)" '5 or fewer' $bad.Count (@($bad | Select-Object -First 10) -join ', ')
          }}
        @{Id='TIME-01';Area=16;Name='Clock accuracy';Admin=$false;Online=$true;Source='w32tm'
          Fix='Use Settings, Time and language, Sync now.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$text = (& w32tm.exe /stripchart /computer:time.windows.com /samples:1 /dataonly 2>&1) -join ' '
if ($text -notmatch '([+-]\d+[.,]\d+)s') { throw 'The time server did not answer.' }
$off = [Math]::Abs([double]($Matches[1].Replace(',','.') -as [double]))
New-Reading $(if ($off -gt 300) { 'Critical' } elseif ($off -gt 5) { 'Warning' } else { 'Healthy' }) "$([Math]::Round($off,2)) seconds off" '5 seconds or less' ([Math]::Round($off,2))
          }}
        @{Id='CERT-01';Area=17;Name='Computer certificates';Admin=$false;Online=$false;Source='Certificate store'
          Fix='Find which program uses the certificate before renewing or removing it.';Risk='Medium';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$c = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop)
if (-not $c.Count) { return New-Reading 'Not applicable' 'No computer certificates' '' }
$old = @($c | Where-Object { $_.NotAfter -lt [datetime]::Now }); $soon = @($c | Where-Object { $_.NotAfter -ge [datetime]::Now -and $_.NotAfter -lt [datetime]::Now.AddDays(30) })
New-Reading $(if ($old.Count + $soon.Count) { 'Warning' } else { 'Healthy' }) "$($old.Count) expired, $($soon.Count) expiring within 30 days, $($c.Count) in all" 'None expired or expiring' ($old.Count + $soon.Count)
          }}
        @{Id='GPO-01';Area=18;Name='Group Policy processing';Admin=$false;Online=$false;Source='Event Log'
          Fix='Check DNS and domain controller access first.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
if (-not $facts.Roles.Domain) { return New-Reading 'Not applicable' 'This computer is not in a domain' '' }
$n = Count-Event System @(1006,1030,1053,1054,1055,1058,1129) 7 '^Microsoft-Windows-GroupPolicy$'
New-Reading $(if ($n) { 'Warning' } else { 'Healthy' }) "$n event(s) in 7 days" '0' $n
          }}
        @{Id='USER-01';Area=19;Name='User profile failures, 30 days';Admin=$false;Online=$false;Source='Event Log'
          Fix='Back up the profile folder before repairing it.';Risk='High';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$n = Count-Event Application @(1500,1502,1508,1511,1515) 30 '^Microsoft-Windows-User Profiles Service$'
New-Reading $(if ($n) { 'Critical' } else { 'Healthy' }) "$n event(s)" '0' $n
          }}
        @{Id='BAK-01';Area=20;Name='Restore points';Admin=$true;Online=$false;Source='CIM'
          Fix='Turn on System Protection for the Windows drive.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$r = @(Get-CimInstance -Namespace root\default SystemRestore -ErrorAction Stop)
New-Reading $(if ($r.Count) { 'Healthy' } else { 'Warning' }) "$($r.Count) restore point(s)" 'At least 1' $r.Count 'A restore point is not a backup of your files.'
          }}
        @{Id='BAK-02';Area=20;Name='Shadow copy writers';Admin=$true;Online=$false;Source='vssadmin'
          Fix='Restart, then check again before changing services.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$text = @(& vssadmin.exe list writers 2>&1) -join "`n"
$states = @([regex]::Matches($text,'\[(\d+)\]') | ForEach-Object { $_.Groups[1].Value })
if (-not $states.Count) { throw 'No writer status was returned.' }
$bad = @($states | Where-Object { $_ -ne '1' }).Count
New-Reading $(if ($bad) { 'Warning' } else { 'Healthy' }) "$bad of $($states.Count) not stable" '0' $bad
          }}
        @{Id='BAK-03';Area=20;Name='Backup of your files';Admin=$false;Online=$false;Source='None'
          Fix='Check your backup program, then restore one file to prove that it works.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
New-Reading 'Not tested' 'Windows cannot show whether other backup software works' 'A recent backup and a successful restore test'
          }}
        @{Id='PORT-01';Area=21;Name='Connections left open by programs';Admin=$false;Online=$false;Source='NetTCPIP'
          Fix='Find the program that holds them and update it.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$t = @(Get-NetTCPConnection -ErrorAction Stop)
$n = @($t | Where-Object { [string]$_.State -eq 'CloseWait' }).Count
New-Reading $(if ($n -gt 200) { 'Warning' } else { 'Healthy' }) "$n in CLOSE_WAIT, $($t.Count) in all" '200 or fewer' $n
          }}
        @{Id='PORT-02';Area=21;Name='Programs accepting network connections';Admin=$false;Online=$false;Source='NetTCPIP'
          Fix='Confirm that you use the program on each listed port.';Risk='Low';Undo='Yes';Approval='Yes';Link='';Verify='Run this scan again.'
          Run={
$t = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -notin '127.0.0.1','::1' } | Sort-Object LocalPort -Unique)
$risky = @($t | Where-Object { $_.LocalPort -in 21,23,5900 })
New-Reading $(if ($risky.Count) { 'Warning' } else { 'Healthy' }) "$($t.Count) port(s)" 'No FTP, Telnet or VNC' $risky.Count (@($t | Select-Object -First 25 | ForEach-Object LocalPort) -join ', ')
          }}
        @{Id='REM-01';Area=28;Name='Windows management service';Admin=$false;Online=$false;Source='CIM'
          Fix='Check CPU load and WMI-Activity events.';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Run this scan again.'
          Run={
$w = [Diagnostics.Stopwatch]::StartNew(); $null = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $ms = [int]$w.ElapsedMilliseconds
New-Reading $(if ($ms -gt 5000) { 'Warning' } else { 'Healthy' }) "Answered in $ms ms" '5000 ms or less' $ms
          }}
        @{Id='REM-02';Area=28;Name='Remote PowerShell';Admin=$false;Online=$false;Source='CIM'
          Fix='Turn it off if you do not manage this computer remotely.';Risk='Low';Undo='Yes';Approval='Yes';Link='https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/errors-when-you-run-winrm-commands';Verify='Run this scan again.'
          Run={
$s = Get-CimInstance Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop
if ($s.State -eq 'Running') { return New-Reading Warning 'The service is running' 'Off unless you use it' }
New-Reading Healthy 'Off, the normal state for a home or office PC' 'Off unless you use it'
          }}
    )
}

function New-CheckRecord {
    param($Check,$Result,[string]$Evidence)
    $status = [string]$Result.Status
    $attention = $status -in 'Warning','Critical'
    [pscustomobject][ordered]@{
        CheckId=$Check.Id; CheckName=$Check.Name; Area=$Check.Area; Category=(Get-CheckArea)[[int]$Check.Area]; Target='This computer'; TargetRole=$facts.Roles.Summary
        Timestamp=[datetime]::Now.ToString('o'); Status=$status; Severity=$(if ($status -eq 'Critical') { 'High' } elseif ($status -eq 'Warning') { 'Medium' } else { 'None' })
        ActualValue=(Hide-PersonalData $Result.Actual); ExpectedValue=$Result.Expected; Value=$Result.Value; Evidence=(Hide-PersonalData $(if ($Evidence) { $Evidence } else { [string]$Result.Evidence })); DataSource=$Check.Source
        Confidence=$(if ($status -in 'Healthy','Warning','Critical') { 'Direct reading' } else { 'None' })
        RecommendedAction=$(if ($attention) { $Check.Fix }); RemediationRisk=$(if ($attention) { $Check.Risk }); Reversible=$(if ($attention) { $Check.Undo }); ApprovalNeeded=$(if ($attention) { $Check.Approval })
        HowToVerify=$(if ($attention) { $Check.Verify }); SolutionSource=$(if ($attention -and $Check.Link) { $Check.Link }); SolutionLevel=$(if ($attention) { if ($Check.Link) { 'Microsoft page on this subject' } else { 'General advice, no source attached' } })
        ProbableCause=$null; BusinessImpact=$null; TicketReference=$null; Trend=$null
    }
}

function Invoke-HealthCheck {
    param($Check,[bool]$Elevated,[bool]$NoNetwork)
    if ($Check.Admin -and -not $Elevated) { return New-CheckRecord $Check (New-Reading 'Not tested' 'Needs administrator rights') }
    if ($Check.Online -and $NoNetwork) { return New-CheckRecord $Check (New-Reading 'Not tested' 'Skipped because Offline was chosen') }
    try {
        $result = @(& $Check.Run) | Where-Object { $_ -and $_.PSObject.Properties['Status'] } | Select-Object -Last 1
        if (-not $result -or $result.Status -notin 'Healthy','Warning','Critical','Unknown','Not applicable','Not tested') { $result = New-Reading Unknown 'The check gave no usable result' }
        New-CheckRecord $Check $result
    } catch { New-CheckRecord $Check (New-Reading 'Collection failed' 'The reading could not be taken') $_.Exception.Message }
}

function Get-SharedCause {
    # Looks for one upstream fault that explains several results.
    param($Records)
    $state = @{}
    foreach ($record in $Records) { $state[$record.CheckId] = $record.Status }
    $bad = { param($Id) $state[$Id] -in 'Warning','Critical' }
    $failed = { param($Id) $state[$Id] -in 'Critical','Collection failed' }
    if ((& $bad 'NET-01') -or (& $bad 'NET-02')) {
        $effects = @('DNS-01','NET-04','TIME-01','UPD-03' | Where-Object { & $failed $_ })
        if ($effects.Count) { [pscustomobject]@{Cause='Network connection';Explains=$effects;Advice='Fix the adapter or address first. The other failures may follow from it.'} }
    } elseif (& $failed 'DNS-01') {
        $effects = @('NET-04','TIME-01','UPD-03','AD-01','GPO-01' | Where-Object { & $failed $_ })
        if ($effects.Count) { [pscustomobject]@{Cause='DNS name lookups';Explains=$effects;Advice='Check DNS before treating these as separate faults.'} }
    }
    if ((& $bad 'DISK-01') -and ((& $bad 'UPD-01') -or (& $bad 'UPD-02') -or (& $bad 'UPD-06'))) {
        [pscustomobject]@{Cause='Low drive space';Explains=@('UPD-01','UPD-02','UPD-06' | Where-Object { & $bad $_ });Advice='Updates need free space. Make room, then try them again.'}
    }
    if ((& $bad 'OS-04') -and ((& $bad 'UPD-01') -or (& $bad 'UPD-02') -or (& $bad 'UPD-06'))) {
        [pscustomobject]@{Cause='Damaged Windows component store';Explains=@('UPD-01','UPD-02','UPD-06' | Where-Object { & $bad $_ });Advice='Repair the component store before trying updates again.'}
    }
    if (((& $bad 'DISK-03') -or (& $bad 'DISK-04')) -and ((& $bad 'DISK-02') -or (& $bad 'APP-01') -or (& $bad 'OS-05'))) {
        [pscustomobject]@{Cause='Storage device or connection';Explains=@('DISK-02','APP-01','OS-05' | Where-Object { & $bad $_ });Advice='Back up now and test the drive before looking at software.'}
    }
}

function Set-CheckTrend {
    param($Records,$Baseline)
    $old = @{}
    foreach ($record in $Baseline.Results) { $old[[string]$record.CheckId] = $record }
    $rank = @{Healthy=0;Warning=1;Critical=2}
    foreach ($record in $Records) {
        $before = $old[$record.CheckId]
        if (-not $before) { $record.Trend = 'New check'; continue }
        if (-not $rank.ContainsKey($record.Status) -or -not $rank.ContainsKey([string]$before.Status)) { $record.Trend = 'Not comparable'; continue }
        $word = if ($rank[$record.Status] -gt $rank[[string]$before.Status]) { 'Worse' } elseif ($rank[$record.Status] -lt $rank[[string]$before.Status]) { 'Better' } else { 'Same' }
        $record.Trend = if ($null -ne $record.Value -and $null -ne $before.Value) { "$word ($($before.Value) then $($record.Value))" } else { $word }
    }
}

function New-HealthScanHtml {
    param($Scan)
    $style = @'
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--soft:#57606a;--line:#d8dee4;--critical:#b3261e;--error:#c2410c;--warning:#8a6100;--fault:#6d28d9;--good:#1a7f37;--info:#0b63c4;--criticalbg:#fdecea;--errorbg:#fff1e7;--warningbg:#fff8dc;--faultbg:#f3edff;--goodbg:#e8f7ec;--infobg:#e9f2fd}
@media (prefers-color-scheme:dark){:root{--bg:#0f1317;--card:#181d23;--ink:#e6eaee;--soft:#9aa5b1;--line:#2d353e;--critical:#ff8a80;--error:#ffa066;--warning:#e9c349;--fault:#c4a7ff;--good:#6fd58a;--info:#79b8ff;--criticalbg:#3a1a18;--errorbg:#37210f;--warningbg:#322a0d;--faultbg:#2a1f44;--goodbg:#14301c;--infobg:#122a44}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:1040px;margin:0 auto;padding:28px 20px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px}p{margin:6px 0}
.soft{color:var(--soft)}a{color:var(--info);overflow-wrap:anywhere}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:18px 0}
.tile,.card,.box{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}.tile b{display:block;font-size:24px;line-height:1.2}
.card,.box{margin:10px 0;border-left:6px solid var(--line)}.card h3{font-size:16px;margin:0 0 4px;overflow-wrap:anywhere}
.critical{border-left-color:var(--critical)}.error{border-left-color:var(--error)}.warning{border-left-color:var(--warning)}.fault{border-left-color:var(--fault)}.good{border-left-color:var(--good)}.info{border-left-color:var(--info)}
.box.critical{background:var(--criticalbg)}.box.error{background:var(--errorbg)}.box.warning{background:var(--warningbg)}.box.fault{background:var(--faultbg)}.box.good{background:var(--goodbg)}.box.info{background:var(--infobg)}
.tag{display:inline-block;border-radius:4px;padding:1px 8px;margin:0 6px 4px 0;font-size:12.5px;font-weight:600;border:1px solid currentColor}
.tag.critical{color:var(--critical);background:var(--criticalbg)}.tag.error{color:var(--error);background:var(--errorbg)}.tag.warning{color:var(--warning);background:var(--warningbg)}.tag.fault{color:var(--fault);background:var(--faultbg)}.tag.good{color:var(--good);background:var(--goodbg)}.tag.info{color:var(--info);background:var(--infobg)}
.message{font:13px/1.5 Consolas,ui-monospace,monospace;background:var(--bg);border-radius:6px;padding:8px 10px;margin:8px 0;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card);border:1px solid var(--line)}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:13px;color:var(--soft)}
@media print{body{background:#fff}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}.card,.box,tr{break-inside:avoid}}
details{margin:6px 0}summary{cursor:pointer;color:var(--info)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:2px 16px}
'@
    $class = @{Healthy='good';Warning='warning';Critical='critical';Unknown='info';'Not applicable'='info';'Not tested'='info';'Collection failed'='error'}
    $html = [Collections.Generic.List[string]]::new()
    $html.Add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''"><title>Windows health scan</title><style>' + $style + '</style></head><body><main><h1>Windows health scan</h1>')
    $html.Add(('<p class="soft">Finished {0} in {1} seconds. {2}. Administrator: {3}.</p><div class="tiles">' -f (ConvertTo-HtmlText $Scan.Finished),$Scan.Seconds,(ConvertTo-HtmlText $Scan.Role),$(if ($Scan.Elevated) { 'yes' } else { 'no' })))
    foreach ($name in 'Critical','Warning','Healthy','Unknown','Collection failed','Not tested','Not applicable') {
        $html.Add(('<div class="tile"><b>{0}</b><span class="tag {1}">{2}</span></div>' -f @($Scan.Results | Where-Object Status -eq $name).Count,$class[$name],$name))
    }
    $html.Add('</div>')
    if (-not $Scan.Elevated) { $html.Add('<div class="box error"><b>Not run as administrator.</b> Security, encryption and component checks were not tested.</div>') }
    foreach ($item in $Scan.SharedCauses) { $html.Add(('<div class="box fault"><b>Check this first: {0}</b><p>It may explain {1}. {2}</p></div>' -f (ConvertTo-HtmlText $item.Cause),(ConvertTo-HtmlText ($item.Explains -join ', ')),(ConvertTo-HtmlText $item.Advice))) }
    $html.Add('<h2>Needs attention</h2>')
    $order = @{Critical=1;Warning=2;'Collection failed'=3}
    $urgent = @($Scan.Results | Where-Object { $_.Status -in 'Critical','Warning','Collection failed' } | Sort-Object @{Expression={ $order[[string]$_.Status] }}, Area, CheckId)
    if (-not $urgent.Count) { $html.Add('<div class="box info">No warnings. Check what was not tested before treating this as a clean result.</div>') }
    foreach ($item in $urgent) {
        $html.Add(('<div class="card {0}"><h3>{1}</h3><span class="tag {0}">{2}</span><span class="soft">{3}, {4}</span><p><b>{5}</b></p><p class="soft">Expected: {6}</p>' -f $class[$item.Status],(ConvertTo-HtmlText $item.CheckName),$item.Status,(ConvertTo-HtmlText $item.Category),$item.CheckId,(ConvertTo-HtmlText $item.ActualValue),(ConvertTo-HtmlText $item.ExpectedValue)))
        if ($item.Evidence) { $html.Add(('<div class="message">{0}</div>' -f (ConvertTo-HtmlText $item.Evidence))) }
        if ($item.RecommendedAction) {
            $html.Add(('<p><b>What to do:</b> {0}</p><div class="grid soft"><span>Risk: {1}</span><span>Can be undone: {2}</span><span>Ask before doing it: {3}</span><span>Source: {4}</span></div>' -f (ConvertTo-HtmlText $item.RecommendedAction),$item.RemediationRisk,$item.Reversible,$item.ApprovalNeeded,$(if ($item.SolutionSource) { ConvertTo-HtmlLink $item.SolutionSource $item.SolutionLevel } else { ConvertTo-HtmlText $item.SolutionLevel })))
        }
        if ($item.Trend) { $html.Add(('<p class="soft">Since the earlier scan: {0}</p>' -f (ConvertTo-HtmlText $item.Trend))) }
        $html.Add('</div>')
    }
    $html.Add('<h2>Every area of the checklist</h2><div class="scroll"><table><tr><th>Area</th><th>Checks run</th><th>Result</th></tr>')
    $areas = Get-CheckArea
    foreach ($number in 1..33) {
        $set = @($Scan.Results | Where-Object Area -eq $number)
        $tags = @($set | Group-Object Status | ForEach-Object { '<span class="tag {0}">{1} {2}</span>' -f $class[$_.Name],$_.Count,$_.Name }) -join ''
        if (-not $tags) { $tags = '<span class="tag info">Not selected</span>' }
        $html.Add(('<tr><td>{0}. {1}</td><td>{2}</td><td>{3}</td></tr>' -f $number,(ConvertTo-HtmlText $areas[[int]$number]),@($set | Where-Object { $_.Status -in 'Healthy','Warning','Critical','Unknown' }).Count,$tags))
    }
    $html.Add('</table></div><h2>All results</h2><div class="scroll"><table><tr><th>Check</th><th>Result</th><th>Reading</th><th>Expected</th></tr>')
    foreach ($item in ($Scan.Results | Sort-Object Area,CheckId)) {
        $html.Add(('<tr><td>{0}<br><span class="soft">{1}</span></td><td><span class="tag {2}">{3}</span></td><td>{4}</td><td>{5}</td></tr>' -f (ConvertTo-HtmlText $item.CheckName),$item.CheckId,$class[$item.Status],$item.Status,(ConvertTo-HtmlText $item.ActualValue),(ConvertTo-HtmlText $item.ExpectedValue)))
    }
    $html.Add('</table></div></main></body></html>')
    $html -join "`n"
}

$library = Join-Path $PSScriptRoot 'ErrorFinder.ps1'
if (-not (Test-Path -LiteralPath $library)) { throw 'ErrorFinder.ps1 must be in the same folder as HealthScan.ps1.' }
$tokens = $null; $problems = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($library,[ref]$tokens,[ref]$problems)
if ($problems.Count) { throw "ErrorFinder.ps1 could not be read: $($problems[0])" }
. ([scriptblock]::Create((@($tree.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] },$false) | ForEach-Object { $_.Extent.Text }) -join "`n")))
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'HealthScan must run on Windows.' }

$folder = if ($OutputFolder) { Resolve-ErrorFinderPath $OutputFolder } else { $PSScriptRoot }
if (-not $AsObject -and -not [IO.Directory]::Exists($folder)) { throw 'OutputFolder must already exist.' }
$baseline = if ($BaselinePath) { [IO.File]::ReadAllText((Resolve-ErrorFinderPath $BaselinePath)) | ConvertFrom-Json -ErrorAction Stop }
if ($baseline -and -not $baseline.PSObject.Properties['Results']) { throw 'BaselinePath is not a HealthScan file.' }

$clock = [Diagnostics.Stopwatch]::StartNew()
$elevated = [bool](Test-Elevated)
Write-Progress -Activity 'Health scan' -Status 'Identifying this computer'
$system = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$installed = @(Get-Service -ErrorAction SilentlyContinue | ForEach-Object Name)
$kind = switch ([int]$system.DomainRole) { 4 { 'Domain controller' } 5 { 'Domain controller' } 2 { 'Server' } 3 { 'Server' } default { 'Workstation' } }
$virtual = "$($system.Manufacturer) $($system.Model)" -match 'Virtual|VMware|KVM|QEMU|Xen|Parallels'
$facts = [pscustomobject]@{
    Roles=[pscustomobject]@{Domain=[bool]$system.PartOfDomain;Virtual=$virtual;Summary="$(if ($virtual) { 'Virtual' } else { 'Physical' }) $($kind.ToLowerInvariant()), $(if ($system.PartOfDomain) { 'in a domain' } else { 'not in a domain' })"}
    Hardware=$null; Logs=@(); Updates=$null; StoreProblem=$null
}
$selected = @(Get-HealthCheckList | Where-Object { -not $Area -or $_.Area -in $Area })
$wanted = @($selected | ForEach-Object Area | Sort-Object -Unique)
if (@($wanted | Where-Object { $_ -in 2,3,4,12 }).Count) { Write-Progress -Activity 'Health scan' -Status 'Reading storage, CPU and memory'; $facts.Hardware = Get-HardwareFact }
if ($wanted -contains 5) { Write-Progress -Activity 'Health scan' -Status 'Counting logged errors'; $facts.Logs = @('System','Application' | ForEach-Object { Get-LogTotal $_ }) }
if ($wanted -contains 11) {
    Write-Progress -Activity 'Health scan' -Status 'Checking Windows updates. This can take up to three minutes.'
    $store = Get-EventBatch @{LogName='Microsoft-Windows-Store/Operational';Id=@(2008);Level=@(2);StartTime=[datetime]::Now.AddDays(-1);EndTime=[datetime]::Now} 1000
    if ($store.Status -eq 'Unavailable') { $facts.StoreProblem = $store.Detail }
    $facts.Updates = Get-UpdateAssessment (Get-UpdateFact (-not $Offline)) $store.Events.Count ([datetime]::Now)
}
$number = 0
$results = @(foreach ($check in $selected) {
    $number++
    Write-Progress -Activity 'Health scan' -Status $check.Name -PercentComplete (100 * $number / $selected.Count)
    Invoke-HealthCheck $check $elevated $Offline.IsPresent
})
$plain = @{Admin=$false;Online=$false;Source='Services';Fix='';Risk='';Undo='';Approval='';Link='';Verify=''}
foreach ($module in (Get-RoleModule)) {
    if ($Area -and $module.Area -notin $Area) { continue }
    $present = @($installed | Where-Object { $_ -like $module.Service }).Count -gt 0
    $entry = $plain.Clone(); $entry.Id = 'ROLE-' + $module.Service.TrimEnd('*'); $entry.Area = $module.Area; $entry.Name = $module.Name
    $results += New-CheckRecord $entry $(if ($present) { New-Reading 'Not tested' 'This role is installed, but its module has not been built' } else { New-Reading 'Not applicable' 'This role is not installed' })
}
$fixed = @(
    @{Id='VIRT-01';Area=22;Name='Virtual machine guest';Result=$(if ($virtual) { New-Reading 'Not tested' 'Virtual machine checks have not been built' } else { New-Reading 'Not applicable' 'This is a physical computer' })}
    @{Id='COMP-01';Area=29;Name='Approved configuration';Result=(New-Reading 'Not tested' 'No approved baseline was supplied, so drift cannot be judged')}
    @{Id='TREND-01';Area=30;Name='Comparison with an earlier scan';Result=$(if ($baseline) { New-Reading Healthy "Compared with $($baseline.Finished)" } else { New-Reading 'Not tested' 'Supply BaselinePath to compare scans' })}
)
foreach ($item in $fixed) {
    if ($Area -and $item.Area -notin $Area) { continue }
    $entry = $plain.Clone(); $entry.Id = $item.Id; $entry.Area = $item.Area; $entry.Name = $item.Name; $entry.Source = 'Scanner'
    $results += New-CheckRecord $entry $item.Result
}
if (-not $Area -or 31 -in $Area) {
    if (-not $Endpoint) { $entry = $plain.Clone(); $entry.Id = 'DEP-00'; $entry.Area = 31; $entry.Name = 'Systems this computer depends on'; $results += New-CheckRecord $entry (New-Reading 'Not tested' 'Supply Endpoint, for example fileserver:445') }
    $index = 0
    foreach ($target in $Endpoint) {
        $index++
        $name,$port = $target -split ':'
        $entry = $plain.Clone(); $entry.Id = 'DEP-{0:D2}' -f $index; $entry.Area = 31; $entry.Name = "Connection to $target"; $entry.Source = 'TCP test'; $entry.Fix = 'Check DNS, then the firewall, then the service on that computer.'; $entry.Risk = 'Low'; $entry.Undo = 'Yes'; $entry.Approval = 'No'
        $results += New-CheckRecord $entry $(if ($Offline) { New-Reading 'Not tested' 'Skipped because Offline was chosen' } elseif (Test-Port $name ([int]$port)) { New-Reading Healthy 'Connected' 'Connected' } else { New-Reading Critical 'No connection' 'Connected' })
    }
}
$failures = @($results | Where-Object Status -eq 'Collection failed').Count
if (-not $Area -or 32 -in $Area) {
    $entry = $plain.Clone(); $entry.Id = 'SCAN-01'; $entry.Area = 32; $entry.Name = 'Completeness of this scan'; $entry.Source = 'Scanner'; $entry.Fix = 'Run as administrator and read the failed checks.'; $entry.Risk = 'Low'; $entry.Undo = 'Not needed'; $entry.Approval = 'No'
    $results += New-CheckRecord $entry (New-Reading $(if ($failures -or -not $elevated) { 'Warning' } else { 'Healthy' }) "$failures check(s) failed to collect. Administrator: $elevated" 'No failures, run as administrator' $failures)
}
Write-Progress -Activity 'Health scan' -Completed
if ($baseline) { Set-CheckTrend $results $baseline }
$scan = [pscustomobject]@{
    Scanner='HealthScan 1'; Finished=(Format-LocalTime ([datetime]::Now)); Seconds=[int]$clock.Elapsed.TotalSeconds; Elevated=$elevated; Role=$facts.Roles.Summary
    SharedCauses=@(Get-SharedCause $results); Results=$results
}
if ($AsObject) { return $scan }

$stamp = 'HealthScan-{0}' -f [datetime]::Now.ToString('yyyyMMdd-HHmmss',[Globalization.CultureInfo]::InvariantCulture)
$json = Join-Path $folder "$stamp.json"; $page = Join-Path $folder "$stamp.html"
[IO.File]::WriteAllText($json,(ConvertTo-PortableJson $scan 8),[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($page,(New-HealthScanHtml $scan),[Text.UTF8Encoding]::new($false))
$shade = @{Critical='Red';Warning='Yellow';'Collection failed'='Magenta'}
Write-Host "Windows health scan: $($scan.Role). $($scan.Seconds) seconds." -ForegroundColor Cyan
Write-Host (@($results | Group-Object Status | Sort-Object Name | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '   ')
if (-not $elevated) { Write-Host 'Not run as administrator. Several security checks were NOT tested.' -ForegroundColor Yellow }
foreach ($item in $scan.SharedCauses) { Write-Host "Check first: $($item.Cause). It may explain $($item.Explains -join ', ')." -ForegroundColor Magenta }
foreach ($status in 'Critical','Warning','Collection failed') {
    foreach ($item in ($results | Where-Object Status -eq $status)) {
        Write-Host ('[{0}] {1}: {2}' -f $status,$item.CheckName,$item.ActualValue) -ForegroundColor $shade[$status]
        if ($item.RecommendedAction) { Write-Host ('    ' + $item.RecommendedAction) }
    }
}
Write-Host "Report: $page" -ForegroundColor Green
Write-Host "Data for the next comparison: $json"
