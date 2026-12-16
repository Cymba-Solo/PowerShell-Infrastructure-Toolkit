#Requires -Version 5.1
<#
.SYNOPSIS
Tests ErrorFinder.ps1 against simulated event logs and web replies.
.DESCRIPTION
Reads no real event log and makes no network request. Temporary files are removed.
After the suite passes, known defects are planted one at a time in a temporary
copy to confirm that the suite detects them.
.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File .\ErrorFinder.Tests.ps1
#>
[CmdletBinding()]
param(
    [string]$ScriptPath = (Join-Path $PSScriptRoot 'ErrorFinder.ps1'),
    [switch]$SkipPlantedDefects
)

$work = Join-Path ([IO.Path]::GetTempPath()) ('ErrorFinderTests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$global:EF = @{Events=@();Logs=@();Reply=$null;WebError=$null;Calls=@()}

# ---- stand-ins. Functions take precedence over cmdlets of the same name.
function Get-WinEvent {
    [CmdletBinding()]
    param([hashtable]$FilterHashtable,[long]$MaxEvents,[switch]$Oldest,[string[]]$ListLog,[switch]$Force)
    if ($ListLog) {
        return $global:EF.Logs | Where-Object { $entry = $_; @($ListLog | Where-Object { $entry.LogName -like $_ }).Count }
    }
    $f = $FilterHashtable
    if ($f.LogName -eq 'Denied') { throw [UnauthorizedAccessException]::new('Access denied (simulated).') }
    $found = @($global:EF.Events | Where-Object {
        (-not $f.ContainsKey('LogName') -or $_.LogName -eq $f.LogName) -and
        (-not $f.ContainsKey('Path') -or $_.File -eq $f.Path) -and
        ($f.ContainsKey('Path') -or -not $_.File) -and
        (-not $f.ContainsKey('Level') -or $_.Level -in $f.Level) -and
        (-not $f.ContainsKey('Id') -or $_.Id -in $f.Id) -and
        (-not $f.ContainsKey('Keywords') -or ($_.Keywords -band $f.Keywords)) -and
        $_.TimeCreated -ge $f.StartTime -and $_.TimeCreated -le $f.EndTime
    } | Sort-Object TimeCreated -Descending:(-not $Oldest) | Select-Object -First $MaxEvents)
    if (-not $found.Count) {
        throw [Management.Automation.ErrorRecord]::new([Exception]::new('No events (simulated).'),'NoMatchingEventsFound','ObjectNotFound',$null)
    }
    $found
}
function Invoke-RestMethod {
    [CmdletBinding()]
    param($Uri,$Method,$ContentType,$Body,$Headers,$TimeoutSec,$MaximumRedirection,$UserAgent)
    $global:EF.Calls += [pscustomobject]@{Uri=[string]$Uri;Body=$Body;Headers=$Headers}
    if ($global:EF.WebError) { throw $global:EF.WebError }
    $global:EF.Reply
}

$script:nextRecord = 0
function New-TestEvent {
    param([string]$Log,[string]$Provider,[int]$Id,[int]$Level,[datetime]$Time,[object[]]$Values = @(),[hashtable]$Named = @{},[long]$Keywords = 0,[string]$File)
    $script:nextRecord++
    $data = foreach ($name in $Named.Keys) { '<Data Name="{0}">{1}</Data>' -f $name,[Security.SecurityElement]::Escape([string]$Named[$name]) }
    $xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>' + ($data -join '') + '</EventData></Event>'
    $item = [pscustomobject]@{
        LogName=$Log;ProviderName=$Provider;Id=$Id;Level=$Level;TimeCreated=$Time;RecordId=$script:nextRecord
        Properties=@($Values | ForEach-Object { [pscustomobject]@{Value=$_} });Keywords=$Keywords;File=$File
        Message="Message for $Provider $Id";Xml=$xml
    }
    $item | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    $item
}

$tests = [ordered]@{}
function Get-FinderCode {
    # Returns the functions of the script under test so that they can be loaded alone.
    $tokens = $null; $parseErrors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($finder,[ref]$tokens,[ref]$parseErrors)
    if ($parseErrors.Count) { throw "syntax: $($parseErrors[0])" }
    [scriptblock]::Create((@($tree.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] },$false) | ForEach-Object { $_.Extent.Text }) -join "`n"))
}
function New-HardwareFact {
    [pscustomobject]@{
        Volumes=@([pscustomobject]@{Name='C:';SizeGB=500;FreeGB=200;FreePercent=40;Health='Healthy'})
        Disks=@([pscustomobject]@{Name='Test SSD';Type='SSD';Health='Healthy';State='OK';Wear=5;Temperature=40;ReadErrors=0;WriteErrors=0})
        Processor='Test CPU';CpuLoad=12;TopCpu=@([pscustomobject]@{Name='a';Value=3});MemoryGB=16;MemoryUsed=50;CommitUsed=40
        TopMemory=@([pscustomobject]@{Name='b';Value=1.5});HardwareErrors=0;Unknown=@()
    }
}
function New-UpdateFact {
    param([hashtable]$Change = @{})
    $facts = [pscustomobject]@{Build=26200;Revision=10248;Release='25H2';Edition='Professional';HotfixDate=$null;LastCheck=$null;Disabled=@();Policy=@();PausedUntil=$null;RestartPending=$false;DotNet=@();Unknown=@()
        History=@([pscustomobject]@{Title='2026-12 Security Update (KB5135566)';Date=[datetime]'2026-12-09';Result=2;Code=$null},[pscustomobject]@{Title='2026-12 .NET 10 Update';Date=[datetime]'2026-12-09';Result=2;Code=$null})
        Services=@('7971f918-a847-4430-9279-4a52d1efe18d','855e8a7c-ecb4-4ca3-b045-1dfa50104289');Search=[pscustomobject]@{Result=2;Titles=@();Code=$null}}
    foreach ($name in $Change.Keys) { $facts.$name = $Change[$name] }
    $facts
}
function Assert-Equal { param($Actual,$Expected,[string]$What) if ("$Actual" -ne "$Expected") { throw "$What expected '$Expected' but was '$Actual'" } }
function Assert-True { param($Value,[string]$What) if (-not $Value) { throw $What } }
function Get-TestPath { param([string]$Extension) Join-Path $work ([guid]::NewGuid().ToString('N') + $Extension) }
function Assert-Throws {
    param([scriptblock]$Action,[string]$Pattern)
    try { $null = & $Action } catch { if ("$_" -match $Pattern) { return }; throw "wrong error: $_" }
    throw "expected an error matching '$Pattern'"
}

# ---- tests. $finder is the script under test.
$tests['empty logs give a report'] = {
    $r = & $finder -LogName System -Offline -AsObject
    Assert-Equal $r.Findings.Count 0 'findings'
    Assert-Equal $r.Coverage[0].Status 'No matches' 'coverage'
}
$tests['denied log is reported as a gap'] = {
    $r = & $finder -LogName Denied -Offline -AsObject
    Assert-Equal $r.Coverage[0].Status 'Unavailable' 'coverage'
}
$tests['tail limit counts each line once'] = {
    $path = Get-TestPath '.log'
    1..6 | ForEach-Object { "plain line $_" } | Set-Content -LiteralPath $path
    $r = & $finder -LogName System -Offline -AsObject -ApplicationLogPath $path -ApplicationTailLines 10
    $row = @($r.Coverage | Where-Object Log -eq $path)[0]
    Assert-Equal $row.Status 'Application file collected' 'status'
    Assert-True ($row.Detail -like '6 lines*') "detail was $($row.Detail)"
}
$tests['symptom words map to the right categories'] = {
    foreach ($case in @(@('login failed','Sign-in'),@('PowerShell issue',''),@('nothing has changed',''),@('PC suddenly restarted','Restart or boot'))) {
        $r = & $finder -LogName System -Offline -AsObject -Symptom $case[0]
        Assert-Equal ($r.SymptomCategories -join ',') $case[1] $case[0]
    }
}
$tests['related service events corroborate each other'] = {
    $t = (Get-Date).AddHours(-1)
    $global:EF.Events = @(
        New-TestEvent System 'Service Control Manager' 7009 2 $t @('30000','Spooler')
        New-TestEvent System 'Service Control Manager' 7000 2 $t.AddSeconds(1) @('Spooler','%%1053')
    )
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'service failed to start' -IncidentTime $t
    Assert-True $r.NextCheck.EvidenceId 'no specific check was chosen'
    Assert-Equal $r.NextCheck.KnownFacts['Service'] 'Spooler' 'service'
    Assert-Equal @($r.Candidates).Count 1 'causes'
    Assert-Equal @($r.Candidates[0].Supporting).Count 2 'supporting findings'
}
$tests['close rivals are tested in turn'] = {
    $t = (Get-Date).AddHours(-1)
    $path = Get-TestPath '.json'
    $global:EF.Events = @(
        New-TestEvent System 'disk' 153 3 $t @('\Device\Harddisk0\DR0')
        New-TestEvent Application 'Application Error' 1000 2 $t.AddSeconds(5) @('a.exe','1','2','m.dll','1','2','c0000005')
    )
    $r = & $finder -LogName System,Application -Offline -AsObject -Symptom 'disk error then crash' -IncidentTime $t -CasePath $path
    Assert-Equal $r.NextCheck.Hypothesis 'Storage' 'first cause'
    $c = & $finder -CasePath $path -CheckId $r.NextCheck.Id -Result Absent -AsObject
    Assert-Equal "$($c.NextCheck.Hypothesis) $($c.NextCheck.Kind)" 'Storage Corroborate' 'one result must not rule a cause out'
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result Absent -AsObject
    Assert-Equal $c.NextCheck.Hypothesis 'Application crash' 'next cause'
    foreach ($result in 'Absent','Absent') { $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result $result -AsObject }
    Assert-Equal $c.Decision 'DEFER' 'decision'
    Assert-True (-not $c.NextCheck.EvidenceId) 'should ask for a reproduction'
    $r = & $finder -LogName System,Application -Offline -AsObject -Symptom 'disk error then crash' -CasePath $path
    Assert-True (-not $r.NextCheck.EvidenceId) 'the same records must not reopen a ruled-out cause'
    $global:EF.Events += New-TestEvent System 'disk' 153 3 $t.AddSeconds(-0.5) @('\Device\Harddisk0\DR0')
    $global:EF.Events = @($global:EF.Events | Where-Object { $_.Id -ne 153 -or $_.TimeCreated -ne $t })
    $r = & $finder -LogName System,Application -Offline -AsObject -Symptom 'disk error then crash' -CasePath $path
    Assert-Equal $r.NextCheck.Hypothesis 'Storage' 'a new record should reopen the cause once'
}
$tests['inconclusive is not a rejection'] = {
    $path = Get-TestPath '.json'
    $global:EF.Events = @(New-TestEvent System 'disk' 7 2 (Get-Date).AddHours(-1) @('\Device\Harddisk0\DR0'))
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'disk error' -CasePath $path
    $c = & $finder -CasePath $path -CheckId $r.NextCheck.Id -Result Inconclusive -AsObject
    Assert-Equal $c.NextCheck.Hypothesis 'Storage' 'second try'
    Assert-True ($c.NextCheck.Action -match '^Read the SMART') 'second try should use a different check'
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result Inconclusive -AsObject
    Assert-True ($c.NextCheck.Action -notmatch '^Read the SMART') 'third try returns to the first check'
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result Inconclusive -AsObject
    Assert-Equal "$($c.Candidates[0].Status) $($c.Decision)" 'Unresolved GATHER_MORE' 'after three tries'
}
$tests['nearby cause without a symptom match is second in line'] = {
    $t = (Get-Date).AddHours(-1)
    $global:EF.Events = @(
        New-TestEvent System 'disk' 7 2 $t @('\Device\Harddisk0\DR0')
        New-TestEvent Application 'Application Error' 1000 2 $t.AddSeconds(100) @('a.exe'))
    $r = & $finder -LogName System,Application -Offline -AsObject -Symptom 'app crash' -IncidentTime $t
    Assert-Equal (@($r.Candidates | Sort-Object Tier | ForEach-Object Hypothesis) -join ',') 'Application crash,Storage' 'queue'
    Assert-Equal $r.NextCheck.Hypothesis 'Application crash' 'first'
    $r = & $finder -LogName System,Application -Offline -AsObject -Symptom 'app crash'
    Assert-Equal @($r.Candidates).Count 1 'without a time'
}
$tests['rule evidence logged as a warning is read'] = {
    $t = (Get-Date).AddHours(-1)
    $global:EF.Events = @(
        New-TestEvent System 'Microsoft-Windows-DNS-Client' 1014 3 $t @('intranet.example')
        New-TestEvent System 'Unrelated' 1014 3 $t
        New-TestEvent System 'Unrelated' 99 3 $t)
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'dns lookups fail' -IncidentTime $t
    Assert-Equal $r.NextCheck.Hypothesis 'DNS' 'cause'
    Assert-Equal $r.Findings.Count 1 'unrelated warnings stay out'
}
$tests['vendor storage driver resets are recognized'] = {
    $t = (Get-Date).AddHours(-1)
    $global:EF.Events = @(
        New-TestEvent System 'iaStorAC' 129 3 $t @('\Device\RaidPort0')
        New-TestEvent System 'Microsoft-Windows-Time-Service' 129 3 $t @('time.example'))
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'disk is slow' -IncidentTime $t
    Assert-Equal $r.NextCheck.Hypothesis 'Storage' 'cause'
    Assert-Equal $r.Findings.Count 1 'the time service event stays out'
}
$tests['low-ranked evidence still becomes a cause'] = {
    $t = (Get-Date).AddHours(-1)
    $global:EF.Events = @(New-TestEvent System 'iaStorAC' 129 3 $t @('\Device\RaidPort0')) +
        @(1..6 | ForEach-Object { New-TestEvent System "Noise$_" 1 1 $t })
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -IncidentTime $t -Top 3
    Assert-Equal $r.NextCheck.Hypothesis 'Storage' 'cause'
    Assert-Equal @($r.Findings | Where-Object EvidenceId -eq $r.NextCheck.EvidenceId).Count 1 'evidence is listed'
}
$tests['held power button is recognized'] = {
    $global:EF.Events = @(New-TestEvent System 'Microsoft-Windows-Kernel-Power' 41 1 (Get-Date).AddHours(-1) @(0) @{BugcheckCode='0';PowerButtonTimestamp='131728546170882432'})
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'restarted'
    Assert-Equal $r.RestartAssessment.Verdict 'Power button was held' 'verdict'
    Assert-True ($r.NextCheck.Reading -match 'power button') 'reading'
}
$tests['hardware errors have a rule'] = {
    $t = (Get-Date).AddHours(-1)
    $global:EF.Events = @(New-TestEvent System 'Microsoft-Windows-WHEA-Logger' 18 2 $t @() @{ErrorSource='3';ApicId='4'})
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'computer froze' -IncidentTime $t
    Assert-Equal $r.NextCheck.Hypothesis 'Hardware error' 'cause'
}
$tests['recent change is the last cause in line'] = {
    $t = (Get-Date).AddHours(-1)
    $global:EF.Events = @(
        New-TestEvent System 'disk' 7 2 $t @('\Device\Harddisk0\DR0')
        New-TestEvent System 'Service Control Manager' 7045 4 $t.AddHours(-5) @('NewFilter','C:\x.sys')
        New-TestEvent System 'Microsoft-Windows-WindowsUpdateClient' 19 4 $t.AddHours(-2) @('Security Intelligence Update for Microsoft Defender Antivirus')
        New-TestEvent System 'Microsoft-Windows-WindowsUpdateClient' 19 4 $t.AddDays(-9) @('Too old'))
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -IncidentTime $t
    Assert-Equal @($r.RecentChanges).Count 1 'changes'
    Assert-Equal (@($r.Candidates | ForEach-Object Hypothesis) -join ',') 'Storage,Recent change' 'queue'
    Assert-Equal $r.NextCheck.Hypothesis 'Storage' 'first check'
}
$tests['a failed fix keeps a supported cause'] = {
    $path = Get-TestPath '.json'
    $global:EF.Events = @(New-TestEvent System 'disk' 7 2 (Get-Date).AddHours(-1) @('\Device\Harddisk0\DR0'))
    $c = (& $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -CasePath $path).Case
    foreach ($result in 'Observed','Observed','RetestFailed') { $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result $result -AsObject }
    Assert-Equal "$($c.NextCheck.Hypothesis) $($c.NextCheck.Kind)" 'Storage Retest' 'next'
    Assert-True ($c.NextCheck.Action -match 'different approved fix') 'action'
}
$tests['an early retest pass is refused'] = {
    $path = Get-TestPath '.json'
    $global:EF.Events = @(New-TestEvent System 'disk' 7 2 (Get-Date).AddHours(-1) @('\Device\Harddisk0\DR0'))
    $c = (& $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -CasePath $path -SymptomEveryHours 8).Case
    foreach ($result in 'Observed','Observed') { $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result $result -AsObject }
    Assert-Throws { & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result RetestPassed -Observation 'quiet' -AsObject } 'Too early'
}
$tests['disagreeing checks get a tie-break'] = {
    $path = Get-TestPath '.json'
    $global:EF.Events = @(New-TestEvent System 'disk' 7 2 (Get-Date).AddHours(-1) @('\Device\Harddisk0\DR0'))
    $c = (& $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -CasePath $path).Case
    $asked = @($c.NextCheck.Action)
    foreach ($result in 'Absent','Observed') { $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result $result -AsObject; $asked += $c.NextCheck.Action }
    Assert-Equal $c.NextCheck.Kind 'TieBreak' 'kind'
    Assert-Equal @($asked | Sort-Object -Unique).Count 3 'each check should differ'
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result Observed -AsObject
    Assert-Equal "$($c.NextCheck.Kind) $($c.NextCheck.PassNumber)" 'Retest 1' 'two of three support'
}
$tests['an unclear retest repeats only the retest'] = {
    $path = Get-TestPath '.json'
    $global:EF.Events = @(New-TestEvent System 'disk' 7 2 (Get-Date).AddHours(-1) @('\Device\Harddisk0\DR0'))
    $c = (& $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -CasePath $path).Case
    foreach ($result in 'Observed','Observed') { $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result $result -AsObject }
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result RetestPassed -Observation 'ok' -AsObject
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result Inconclusive -AsObject
    Assert-Equal "$($c.NextCheck.Kind) $($c.NextCheck.PassNumber)" 'Retest 2' 'next'
}
$tests['evidence near another occurrence is found'] = {
    $t = (Get-Date).AddHours(-1)
    $earlier = (Get-Date).AddDays(-6)
    $global:EF.Events = @(New-TestEvent System 'disk' 153 3 $earlier.AddSeconds(5) @('\Device\Harddisk0\DR0'))
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -IncidentTime $t
    Assert-True (-not $r.NextCheck.Hypothesis) 'nothing should match one time alone'
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'disk errors' -IncidentTime $t -OtherIncidentTime $earlier
    Assert-Equal $r.NextCheck.Hypothesis 'Storage' 'cause'
}
$tests['decimal and hexadecimal codes are recognized'] = {
    $message = @{
        1='Error while plugin scan for updatesHResult = -2145091564, Identifer = Error'; 2='WSMan operation Enumeration failed, error code 2150858770'
        3='Download job - 2150682319, no code here'; 4='denied (StackHash: 0xA068FF57).'; 5='Return Code: 0x80090029'; 6='Job 2050682319 code 2050682319' }
    $global:EF.Events = @(foreach ($id in $message.Keys) { $one = New-TestEvent System "P$id" $id 2 (Get-Date).AddHours(-1); $one.Message = $message[$id]; $one })
    $r = & $finder -LogName System -Offline -AsObject
    Assert-Equal (@($r.Findings | Sort-Object EventId | ForEach-Object { "$($_.EventId)=$($_.ErrorCode)" }) -join ' ') '1=0x80248014 2=0x80338012 3= 4= 5=0x80090029 6=' 'codes'
}
$tests['online search uses the short name and error code'] = {
    $one = New-TestEvent System 'Microsoft-Windows-WMI-Activity' 5858 2 (Get-Date).AddHours(-1)
    $one.Message = 'User = X; ResultCode = 0x80041032; PossibleCause = Unknown'
    $global:EF.Events = @($one)
    $global:EF.Reply = [pscustomobject]@{results=@([pscustomobject]@{title='WMI-Activity Event 5858 ResultCode 0x80041032';url='https://learn.microsoft.com/en-us/troubleshoot/x';description='d'})}
    $r = & $finder -LogName System -AsObject
    Assert-True ([Uri]::UnescapeDataString($global:EF.Calls[0].Uri) -match 'search=WMI-Activity event 5858 0x80041032&') "query was $($global:EF.Calls[0].Uri)"
    Assert-Equal $r.Findings[0].Sources[0].Match 'Error code' 'match'
}
$tests['personal data is hidden unless requested'] = {
    $one = New-TestEvent System 'X' 1 2 (Get-Date).AddHours(-1)
    $one.Message = 'pat@example.com S-1-5-21-111-222-333-1001 C:\Users\pat.lee\a.txt M.C5_X.0.U.Ab1+iEVOcez1xvJO7IXNWCJiaeo3HKF7muULisL/azQpUbv Microsoft.OutlookForWindows_8wekyb3d8bbwe1234567890 {021E4F06-9DCC-49AD-88CF-ECC2DA314C8A}'
    $global:EF.Events = @($one)
    $text = (& $finder -LogName System -Offline -AsObject).Findings[0].Excerpt
    Assert-Equal $text '<email> <account id> C:\Users\<user>\a.txt <key> Microsoft.OutlookForWindows_8wekyb3d8bbwe1234567890 {021E4F06-9DCC-49AD-88CF-ECC2DA314C8A}' 'hidden'
    $text = (& $finder -LogName System -Offline -AsObject -ShowPersonalData).Findings[0].Excerpt
    Assert-True ($text -like 'pat@example.com*') 'shown on request'
}
$tests['a fault outranks noisy operational channels'] = {
    $global:EF.Events = @(New-TestEvent System 'disk' 153 3 (Get-Date).AddHours(-5) @('\Device\Harddisk0\DR0')) +
        @(1..40 | ForEach-Object { New-TestEvent 'Store/Operational' 'Store' 2008 2 (Get-Date).AddMinutes(-$_) })
    $r = & $finder -LogName System,'Store/Operational' -Offline -AsObject
    Assert-Equal $r.Findings[0].Provider 'disk' 'first finding'
    Assert-Equal $r.FaultSignatures[0].KnownFault 'Storage' 'fault list'
}
$tests['a color-coded report is saved beside the script'] = {
    $one = New-TestEvent System 'disk' 7 2 (Get-Date).AddHours(-1) @('\Device\Harddisk0\DR0')
    $one.Message = 'bad <script>alert(1)</script> & more pat@example.com'
    $global:EF.Events = @($one)
    $folder = Split-Path -Parent $finder
    $before = @(Get-ChildItem -LiteralPath $folder -Filter 'ErrorFinder-Report-*.html').Count
    $null = & $finder -LogName System,Denied -Offline -Symptom 'disk errors' *>&1
    $files = @(Get-ChildItem -LiteralPath $folder -Filter 'ErrorFinder-Report-*.html' | Sort-Object LastWriteTime -Descending)
    Assert-Equal $files.Count ($before + 1) 'report files'
    $text = [IO.File]::ReadAllText($files[0].FullName)
    Assert-True ($text -match '<div class="card error">' -and $text -match '<span class="tag fault">Storage</span>') 'colors'
    Assert-True ($text -match '&lt;script&gt;' -and $text -notmatch '<script') 'log text must be encoded'
    Assert-True ($text -notmatch 'pat@example') 'personal data'
    Assert-True ($text -match 'class="box warning"><b>1 gap') 'coverage gap'
    Assert-True ($text.TrimEnd().EndsWith('</html>')) 'complete page'
    $null = & $finder -LogName System -Offline -NoReportFile *>&1
    $null = & $finder -LogName System -Offline -AsObject
    Assert-Equal @(Get-ChildItem -LiteralPath $folder -Filter 'ErrorFinder-Report-*.html').Count ($before + 1) 'no extra files'
}
function New-ConnectionFact {
    param([hashtable]$Change = @{})
    $server = [pscustomobject]@{Server='slscr.update.microsoft.com';Reached=$true;Secure=$false;Issuer=$null;Trust=$null;Problem='refused'}
    $facts = [pscustomobject]@{ClockOffset=0.7;HostsBlocked=0;Proxy='none';Suites=@('TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384');SuitePolicy=$false;PolicySuites=@();Fips=$false;EccRoot=$true;EccRootBlocked=$false;RootUpdateOff=$false
        Roots=@('Microsoft Root Certificate Authority 2010','Microsoft Root Certificate Authority 2011');Website=[pscustomobject]@{Secure=$true};Servers=@($server)}
    foreach ($name in $Change.Keys) { $facts.$name = $Change[$name] }
    $facts
}
$tests['the cause of failed updates is found'] = {
    . (Get-FinderCode)
    $bios = [pscustomobject]@{ClockErrors=243;Name='Maker 1.0'}
    $verdict = { param($Result,$Cause) ($Result.Rows | Where-Object Cause -eq $Cause).Verdict }
    $right = Get-UpdateRootCause (New-ConnectionFact) $bios
    Assert-Equal (& $verdict $right 'BIOS clock fault') 'Ruled out' 'BIOS with a correct clock'
    Assert-Equal (& $verdict $right 'Network or security program') 'Likely' 'nothing else left'
    $wrong = Get-UpdateRootCause (New-ConnectionFact @{ClockOffset=90000}) $bios
    Assert-Equal (& $verdict $wrong 'BIOS clock fault') 'Likely' 'BIOS with a wrong clock'
    $unread = Get-UpdateRootCause (New-ConnectionFact @{ClockOffset=$null;Suites=$null;Roots=$null}) $bios
    Assert-Equal (@('Wrong clock','BIOS clock fault','Encryption settings','Microsoft root certificates' | ForEach-Object { & $verdict $unread $_ }) -join ',') 'Not checked,Unproven,Not checked,Not checked' 'unread data'
    $suite = Get-UpdateRootCause (New-ConnectionFact @{Suites=@('TLS_RSA_WITH_AES_128_CBC_SHA')}) $bios
    Assert-True ($suite.Summary -like 'Most likely: Encryption settings*') "suite: $($suite.Summary)"
    Assert-Equal (& $verdict $suite 'Network or security program') 'Unproven' 'network behind a likelier cause'
    $case = Get-UpdateRootCause (New-ConnectionFact @{Suites=@('TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384','TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256');SuitePolicy=$true}) $bios '0x80072F8F'
    Assert-Equal "$($case.Likely[0])|$($case.Connected)" 'Encryption settings|False' 'the solved case'
    Assert-True ($case.Next -like '*Fix-CipherPolicy.ps1*' -and $case.Summary -like '*only 2 encryption method(s)*') "solved case: $($case.Summary)"
    $ok = [pscustomobject]@{Server='slscr.update.microsoft.com';Reached=$true;Secure=$true;Issuer='CN=Microsoft ECC Update Secure Server CA 2.1';Trust='None';Problem=$null}
    $later = Get-UpdateRootCause (New-ConnectionFact @{Servers=@($ok)}) $bios '0x80240034'
    Assert-True ($later.Connected -and $later.Summary -like '*later step, with code 0x80240034*') "later step: $($later.Summary)"
    Assert-Equal (& $verdict (Get-UpdateRootCause (New-ConnectionFact @{EccRoot=$false}) $bios) 'Microsoft root certificates') 'Likely' 'missing 2018 certificate'
    Assert-Equal (& $verdict (Get-UpdateRootCause (New-ConnectionFact @{EccRootBlocked=$true}) $bios) 'Microsoft root certificates') 'Likely' 'blocked 2018 certificate'
    Assert-Equal (@(Split-SuiteList 'A, B,,C') -join '|') 'A|B|C' 'list as text'
    Assert-Equal (@(Split-SuiteList @('A','B')) -join '|') 'A|B' 'list as entries'
    Assert-Equal @(Split-SuiteList $null).Count 0 'no list'
    $root = Get-UpdateRootCause (New-ConnectionFact @{Roots=@('Microsoft Root Certificate Authority 2010')}) $bios
    Assert-True ($root.Summary -like '*Missing: Microsoft Root Certificate Authority 2011*') "root: $($root.Summary)"
}
$tests['the BIOS is identified'] = {
    . (Get-FinderCode)
    $facts = [pscustomobject]@{Maker='HP';Model='Test 16';Board='HP 8BD5';BiosMaker='Insyde';BiosVersion='F.31';BiosDate=[datetime]'2024-12-15';SecureBoot=$true;BootCertificates=$null;BootCertificateError=$null;ClockErrors=2;ClockErrorFirst=[datetime]'2026-12-01';ClockErrorLast=[datetime]'2026-12-02';Unknown=@()}
    $result = Get-FirmwareAssessment $facts ([datetime]'2026-12-15')
    Assert-Equal (@($result.Answers | ForEach-Object Answer) -join '|') 'HP, model Test 16|F.31|Failing|On' 'answers'
    Assert-True ($result.Issues[0].Text -like '*https://support.hp.com*') 'support page'
    Assert-Equal $result.Name 'Insyde F.31' 'name'
    $facts.ClockErrors = $null; $facts.BiosVersion = $null
    Assert-Equal (@((Get-FirmwareAssessment $facts ([datetime]'2026-12-15')).Answers | Select-Object -Skip 1 -First 2 | ForEach-Object Answer) -join '|') 'Unknown|Unknown' 'unread data'
}
$tests['the computer maker is found when the BIOS field is blank'] = {
    . (Get-FinderCode)
    $place = { param($Source,$Value,$IsMaker) [pscustomobject]@{Source=$Source;Value=$Value;IsMaker=$IsMaker} }
    $blank = @((& $place 'system maker' 'Default string' $true),(& $place 'system model' 'NucBox K3 Pro' $false),(& $place 'main board maker' 'To be filled by O.E.M.' $true))
    $found = Select-ComputerMaker $blank ''
    Assert-Equal "$($found.Name)|$($found.Source)|$($found.Blank -join ',')" 'GMKtec|system model|system maker,main board maker' 'from the model'
    Assert-Equal (Select-ComputerMaker @(& $place 'system maker' 'GMKtec' $true) '').Name 'GMKtec' 'stated maker'
    Assert-Equal "$((Select-ComputerMaker @(& $place 'system maker' 'Default string' $true) '').Name)" '' 'no guess'
    Assert-Equal (Select-ComputerMaker $blank 'GMKtec').Source 'entered by you' 'entered name'
    Assert-Equal (Select-ComputerMaker @((& $place 'system maker' 'Small Maker Ltd' $true),(& $place 'system SKU' 'SKU9' $false)) '').Name 'Small Maker Ltd' 'unlisted maker'
}
$tests['the chatbot file holds what is needed and hides websites'] = {
    . (Get-FinderCode)
    $bios = Get-FirmwareAssessment ([pscustomobject]@{Maker='GMKtec';MakerSource='system maker';MakerBlank=@();Model='NucBox';Board='GMKtec X';BiosMaker='AMI';BiosVersion='1.07';BiosDate=[datetime]'2024-01-01';SecureBoot=$true;BootCertificates=$null;BootCertificateError=$null;ClockErrors=243;ClockErrorFirst=[datetime]'2026-08-05';ClockErrorLast=[datetime]'2026-12-15';Unknown=@()}) ([datetime]'2026-12-15')
    $updates = Get-UpdateAssessment (New-UpdateFact @{Build=26100;Revision=4351;Search=[pscustomobject]@{Result=4;Titles=@();Code='0x80072F8F'}}) 0 ([datetime]'2026-12-15')
    $tools = @(Get-RemoteTool @([pscustomobject]@{Name='RPCService';DisplayName='RPCService';PathName='C:\x\RemotePC\RemotePCService.exe';State='Running';StartMode='Auto'},[pscustomobject]@{Name='RpcSs';DisplayName='Remote Procedure Call';PathName='svchost.exe';State='Running';StartMode='Auto'}))
    Assert-Equal "$($tools.Count) $($tools[0].Tool)" '1 RemotePC' 'remote tools'
    $health = [pscustomobject]@{Elevated=$true;RemoteTools=$tools;RootCause=(Get-UpdateRootCause (New-ConnectionFact) $bios);Updates=$updates;Firmware=$bios;Hardware=(Get-HardwareAssessment (New-HardwareFact));LogTotals=@();Security=[pscustomobject]@{Items=@();Gaps=@()}}
    $health | Add-Member Fields @([pscustomobject]@{Section='Memory';Field='Modules';Read=$true;Value='8 GB Test'},[pscustomobject]@{Section='Security';Field='TPM';Read=$false;Value='NOT READ: access denied'})
    $dns = [pscustomobject]@{Provider='Microsoft-Windows-DNS-Client';EventId=1014;Signature=$null;Count=1;LastSeen=[datetime]'2026-12-15';ErrorCode=$null;Excerpt='Name private-site.example timed out'}
    $text = ConvertTo-ChatbotBrief ([pscustomobject]@{Version='13';CollectedAt=[datetime]'2026-12-15';Health=$health;Findings=@($dns);RecentChanges=@();Coverage=@();Guide=@([pscustomobject]@{Title='Test problem';Meaning='m';Why='w';Evidence='e';Fix='f';Undo='u';Proof='p';Source='s';Steps=@(@{Do='Look';Run='winver';Expect='26H2';Otherwise='old'})})})
    foreach ($part in 'GMKtec, model NucBox','BIOS: 1.07','[Ruled out] BIOS clock fault','0x80072F8F','26100.4351','Did you install RemotePC','Query: "0x80072F8F" Windows Update Windows 11','Query: GMKtec NucBox BIOS "1.07"','gmktec.com/pages/drivers-and-software','PROVE IT:','Read first: https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-windows-update-error-0x80072f8f','### Problem 1. Test problem','Expected: 26H2','EXPECTED RESULT:','Say MATCH or NO MATCH','- Modules: 8 GB Test','- TPM: NOT READ','What I already tried','Never call a BIOS version faulty','ONE next check') { Assert-True ($text.Contains($part)) "missing: $part" }
    Assert-True (-not $text.Contains('private-site')) 'website name'
    Assert-True (-not $text.Contains('"DNS-Client"')) 'no search for private DNS errors'
    $bios.Model = 'Default string'; $bios.Board = 'Default string'
    $searches = @(Get-SearchPlan ([pscustomobject]@{Health=$health;Findings=@()}) | ForEach-Object Queries)
    Assert-True (-not @($searches -match 'Default string').Count) 'blank BIOS fields stay out of searches'
    $empty = ConvertTo-ChatbotBrief ([pscustomobject]@{Version='13';CollectedAt=[datetime]'2026-12-15';Health=$null;Findings=@();RecentChanges=@();Coverage=@()})
    Assert-True ($empty.Contains('The health checks did not run.')) 'no health data'
}
$tests['every computer field has a value or says it was not read'] = {
    . (Get-FinderCode)
    $fields = @(Get-SystemField)
    Assert-True ($fields.Count -ge 55) "only $($fields.Count) fields"
    Assert-Equal @($fields | Where-Object { -not $_.Value -or (-not $_.Read -and $_.Value -notlike 'NOT READ: *') }).Count 0 'blank fields'
    Assert-Equal @($fields | ForEach-Object { "$($_.Section)|$($_.Field)" } | Select-Object -Unique).Count $fields.Count 'field names'
}
$tests['each problem is explained with an expected result'] = {
    . (Get-FinderCode)
    $cause = [pscustomobject]@{Summary='A policy allows only 2';Next='n';Proof='p';Rows=@();Servers=@();Suites=@();Likely=@('Encryption settings');Connected=$false}
    $updates = Get-UpdateAssessment (New-UpdateFact @{Build=26100;Revision=4351}) 170 ([datetime]'2026-12-15')
    $total = [pscustomobject]@{Log='System';Count=1;Sources=@([pscustomobject]@{Provider='Schannel';EventId=36884;Count=604},[pscustomobject]@{Provider='Microsoft-Windows-DistributedCOM';EventId=10010;Count=9})}
    $health = [pscustomobject]@{Elevated=$true;RootCause=$cause;Updates=$updates;Firmware=$null;Hardware=$null;RemoteTools=@();LogTotals=@($total)}
    $guide = @(Get-ProblemGuide ([pscustomobject]@{Health=$health;Findings=@()}))
    $titles = @($guide | ForEach-Object Title) -join '|'
    foreach ($part in 'blocked by the encryption settings','not patched','Store update checks','Schannel 36884','DistributedCOM 10010') { Assert-True ($titles.Contains($part)) "missing: $part in $titles" }
    foreach ($part in 'wrong clock','BIOS clock','low on space','remote-access','not read') { Assert-True (-not $titles.Contains($part)) "not a problem here: $part" }
    foreach ($item in $guide) {
        foreach ($name in 'Title','Meaning','Why','Evidence','Fix','Undo','Proof','Source') { Assert-True ([string]$item.$name) "$($item.Title) lacks $name" }
        foreach ($step in $item.Steps) { Assert-True ($step.Do -and $step.Expect -and $step.Otherwise) "$($item.Title) has a check without an expected result" }
    }
    Assert-Equal @(Get-ProblemGuide ([pscustomobject]@{Health=$null;Findings=@()})).Count 0 'nothing invented without data'
    $html = ConvertTo-GuideHtml $guide
    Assert-True ($html.Contains('Expected result') -and $html -notmatch '<script') 'page'
}
$tests['an expired Windows version is reported'] = {
    . (Get-FinderCode)
    $answer = { param($Edition) ((Get-UpdateAssessment (New-UpdateFact @{Build=26100;Edition=$Edition}) 0 ([datetime]'2026-12-15')).Answers | Where-Object Question -eq 'Is this Windows version supported?').Answer }
    Assert-Equal (@('Professional','ProfessionalEducation','Core','Enterprise','Education',$null | ForEach-Object { & $answer $_ }) -join ',') 'No,No,No,Yes,Yes,Unknown' 'support'
}
$tests['patch state is judged'] = {
    . (Get-FinderCode)
    $day = [datetime]'2026-12-15'
    $good = Get-UpdateAssessment (New-UpdateFact) 0 $day
    Assert-Equal $good.Issues.Count 0 "issues ($(@($good.Issues | ForEach-Object Text) -join ' | '))"
    Assert-Equal (@($good.Answers | Select-Object -First 3 | ForEach-Object Answer) -join ',') 'Yes,2026-12-09,Yes' 'answers'
    $old = Get-UpdateAssessment (New-UpdateFact @{Revision=9000;History=@([pscustomobject]@{Title='2026-09 Cumulative Update for Windows 11';Date=[datetime]'2026-09-10';Result=2;Code=$null})}) 0 $day
    Assert-Equal $old.Answers[0].Answer 'No' 'old build'
    Assert-Equal @($old.Issues | Where-Object Level -eq 'Critical').Count 2 'old build and age'
    $blocked = Get-UpdateAssessment (New-UpdateFact @{Search=[pscustomobject]@{Result=4;Titles=@();Code='0x80248014'};Disabled=@('wuauserv')}) 0 $day
    Assert-Equal $blocked.Answers[2].Answer 'No' 'cannot check'
    Assert-Equal @($blocked.Issues | Where-Object Level -eq 'Critical').Count 2 'blocked issues'
    $store = Get-UpdateAssessment (New-UpdateFact @{Services=@()}) 177 $day
    Assert-True (@($store.Issues | Where-Object { $_.Text -match '177 time' -and $_.Text -match 'source is missing' }).Count) 'Store failures'
    Assert-True (@($store.Issues | Where-Object { $_.Text -match 'modern \.NET' }).Count) '.NET source'
    $later = Get-UpdateAssessment (New-UpdateFact) 0 ([datetime]'2027-03-01')
    Assert-Equal $later.Answers[0].Answer 'Unknown' 'an old list must not claim a current patch'
    $none = Get-UpdateAssessment (New-UpdateFact @{Build=$null;Search=$null;History=@();Services=$null;Unknown=@('x')}) 0 $day
    Assert-True (@($none.Answers | Where-Object Answer -eq 'Yes').Count -eq 0) 'missing facts must not look good'
}
$tests['security events are explained'] = {
    . (Get-FinderCode)
    $t = Get-Date
    $audit = 'Microsoft-Windows-Security-Auditing'
    $items = @(Get-SecurityItem @(
        @(1..25 | ForEach-Object { New-TestEvent Security $audit 4625 0 $t @() @{LogonType='10'} })
        New-TestEvent Security 'Microsoft-Windows-Eventlog' 1102 4 $t
        New-TestEvent Security 'Other' 4720 4 $t))
    Assert-Equal (@($items | ForEach-Object { "$($_.EventId)=$($_.Level)x$($_.Count)" }) -join ' ') '1102=Criticalx1 4625=Errorx25' 'items'
    Assert-True ($items[1].Meaning -match '25 over the network') 'remote sign-ins'
}
$tests['storage, CPU and RAM are judged'] = {
    . (Get-FinderCode)
    $fine = Get-HardwareAssessment (New-HardwareFact)
    Assert-Equal $fine.Issues.Count 0 "issues ($(@($fine.Issues | ForEach-Object Text) -join ' | '))"
    Assert-Equal (@($fine.Answers | ForEach-Object Level | Sort-Object -Unique) -join ',') 'Good' 'healthy levels'
    $bad = New-HardwareFact
    $bad.Volumes[0].FreePercent = 3; $bad.Disks[0].Health = 'Unhealthy'; $bad.CpuLoad = 97; $bad.MemoryUsed = 93; $bad.HardwareErrors = 4
    $result = Get-HardwareAssessment $bad
    Assert-Equal (@($result.Issues | ForEach-Object Level) -join ',') 'Critical,Critical,Error,Error,Error' 'bad levels'
    $bad = New-HardwareFact
    $bad.Disks[0].ReadErrors = 2
    Assert-Equal @((Get-HardwareAssessment $bad).Issues).Count 1 'a healthy label must not hide uncorrected errors'
    $empty = [pscustomobject]@{Volumes=@();Disks=@();Processor=$null;CpuLoad=$null;TopCpu=@();MemoryGB=$null;MemoryUsed=$null;CommitUsed=$null;TopMemory=@();HardwareErrors=$null;Unknown=@('x')}
    Assert-Equal (@((Get-HardwareAssessment $empty).Answers | ForEach-Object Answer | Sort-Object -Unique) -join ',') 'Unknown' 'unread items'
}
$tests['health page and console output complete'] = {
    . (Get-FinderCode)
    $health = [pscustomobject]@{Elevated=$false;Updates=(Get-UpdateAssessment (New-UpdateFact @{Revision=1}) 5 ([datetime]'2026-12-15'))
        Security=[pscustomobject]@{Checked=$false;Since=(Get-Date);Items=@();Gaps=@('Security log was NOT checked <b>')}
        Hardware=(Get-HardwareAssessment (New-HardwareFact))
        ServiceLogs=[pscustomobject]@{Read=150;Unread=2;WithErrors=1;Top=@([pscustomobject]@{Log='Store/Operational';Count=900;LastSevenDays=177;Sources=@([pscustomobject]@{EventId=2008;Count=900})})}
        LogTotals=@([pscustomobject]@{Log='System';Count=7012;LastSevenDays=80;Oldest=(Get-Date);Problem=$null;DotNet=0;Sources=@([pscustomobject]@{Provider='P';EventId=1;Count=7000;LastSeen=(Get-Date)})})
        Power=@(Get-PowerEvent @(New-TestEvent System 'Microsoft-Windows-Kernel-General' 13 4 (Get-Date)))}
    $page = ConvertTo-HealthHtml $health
    Assert-True ($page -match '7,012' -and $page -match 'NOT checked &lt;b&gt;' -and $page -match '<span class="tag critical">No</span>' -and $page -match 'Windows shut down' -and $page -match 'Store/Operational' -and $page -match 'Test SSD') 'page'
    $null = Write-SystemHealth $health *>&1
}
$tests['ordinary .NET messages are not crashes'] = {
    $t = (Get-Date).AddHours(-1)
    $real = New-TestEvent Application '.NET Runtime' 1023 2 $t
    $real.Message = 'Description: A .NET application failed. Application: Tool.exe Path: C:\Tool.exe'
    $global:EF.Events = @((New-TestEvent Application '.NET Runtime' 1000 2 $t),$real)
    $r = & $finder -LogName Application -Offline -AsObject
    Assert-Equal (@($r.FaultSignatures | ForEach-Object EventId) -join ',') '1023' 'faults'
    Assert-Equal @($r.Findings | Where-Object EventId -eq 1023)[0].Facts['Application'] 'Tool.exe' 'application'
    Assert-True (-not $r.Health) 'a limited run must not claim a health check'
}
$tests['every rule is complete'] = {
    $tokens = $null; $parseErrors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($finder,[ref]$tokens,[ref]$parseErrors)
    $definition = $tree.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-CauseRule' },$false) | Select-Object -First 1
    . ([scriptblock]::Create($definition.Extent.Text))
    $all = @(Get-CauseRule)
    Assert-Equal $all.Count 15 'rules'
    foreach ($rule in $all) {
        foreach ($field in 'Name','Window','Cue','Provider','Ids','Action','Expected','Observed','Absent','Alternate') { Assert-True $rule[$field] "$($rule.Name) lacks $field" }
        $null = [regex]::new($rule.Cue); $null = [regex]::new($rule.Provider)
    }
}
$tests['case from the previous version still works'] = {
    $path = Get-TestPath '.json'
    '{"SchemaVersion":1,"CaseId":"old","Status":"Open","History":[],"NextCheck":{"Id":"x1","Kind":"Retest","Action":"a","Expected":"e","IfObserved":"o","IfAbsent":"b","EvidenceId":"F001"}}' | Set-Content -LiteralPath $path
    $c = & $finder -CasePath $path -CheckId x1 -Result RetestPassed -Observation 'fine' -AsObject
    Assert-Equal $c.Status 'Resolved' 'status'
}
$tests['random scenarios match the reference model'] = {
    $vectorPath = Join-Path $PSScriptRoot 'ErrorFinder.Vectors.json'
    if (-not (Test-Path -LiteralPath $vectorPath)) { throw 'ErrorFinder.Vectors.json must be beside this test file' }
    $tokens = $null; $parseErrors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($finder,[ref]$tokens,[ref]$parseErrors)
    if ($parseErrors.Count) { throw "syntax: $($parseErrors[0])" }
    $code = @($tree.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] },$false) | ForEach-Object { $_.Extent.Text }) -join "`n"
    . ([scriptblock]::Create($code))
    $words = @{O='Observed';A='Absent';I='Inconclusive';P='RetestPassed';F='RetestFailed'}
    $data = [IO.File]::ReadAllText($vectorPath) | ConvertFrom-Json
    $number = 0
    foreach ($vector in $data.Scenarios) {
        $number++
        $list = @(foreach ($row in $vector.c) {
            [pscustomobject]@{Hypothesis=$row.h;Status='Open';Tier=$row.t;Distance=$row.d;Rank=$row.r;EvidenceId="F-$($row.h)";Supporting=@();RecordId=1;Facts=$null
                Action='a';Expected='e';IfObserved='o';IfAbsent='b';Setbacks=0;FixTries=0;Reopened=0;Supports=0;Against=0;Unclear=0;LastAction=$null;Alternate='z';Reading=$null}
        })
        $case = [pscustomobject]@{Status='Open';History=@();NextCheck=$null;Candidates=$list;RetestsRequired=$data.RetestsRequired;SymptomEveryHours=0;Decision=''}
        $case.NextCheck = New-FwddCheck $case.Candidates ([Collections.Generic.List[object]]::new())
        $case.Decision = $case.NextCheck.Verdict
        $path = @(foreach ($letter in $vector.o.ToCharArray()) {
            $check = $case.NextCheck
            "$($check.Hypothesis):$($check.Kind.Substring(0,1))$($check.PassNumber)"
            $case = Confirm-CaseResult $case $check.Id $words[[string]$letter] 'note'
        }) -join ' '
        $actual = "$path = $($case.Decision)"
        if ($actual -ne $vector.e) { throw "scenario ${number}: expected [$($vector.e)] but was [$actual]" }
    }
    Assert-Equal $number $data.Count 'scenarios replayed'
}
$tests['a check is chosen without an incident time'] = {
    $global:EF.Events = @(New-TestEvent System 'Microsoft-Windows-Kernel-Power' 41 1 (Get-Date).AddHours(-3) @(159) @{BugcheckCode='159'})
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'PC suddenly restarted'
    Assert-True $r.NextCheck.EvidenceId 'no specific check was chosen'
    Assert-Equal $r.NextCheck.KnownFacts['BugcheckCode'] '159 (0x9F)' 'bugcheck'
    Assert-Equal $r.RestartAssessment.Verdict 'Bugcheck recorded' 'verdict'
}
$tests['requested restart is found'] = {
    $global:EF.Events = @(New-TestEvent System 'User32' 1074 4 (Get-Date).AddHours(-2) @('C:\Windows\servicing\TrustedInstaller.exe','PC','Upgrade','0x1','restart'))
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'PC suddenly restarted'
    Assert-Equal $r.RestartAssessment.Verdict 'Requested restart or shutdown' 'verdict'
    Assert-True ($r.RestartAssessment.Records[0].Facts['Process'] -like '*TrustedInstaller.exe') 'process'
}
$tests['zero bugcheck is an unclean restart'] = {
    $global:EF.Events = @(New-TestEvent System 'Microsoft-Windows-Kernel-Power' 41 1 (Get-Date).AddHours(-3) @(0) @{BugcheckCode='0'})
    $r = & $finder -LogName System -Offline -AsObject -Symptom 'restarted'
    Assert-Equal $r.RestartAssessment.Verdict 'Unclean restart without a recorded bugcheck' 'verdict'
}
$tests['incident before the window is still collected'] = {
    $t = (Get-Date).AddDays(-3)
    $global:EF.Events = @(New-TestEvent System 'disk' 7 2 $t @('\Device\Harddisk0\DR0'))
    $r = & $finder -LogName System -Offline -AsObject -IncidentTime $t -HoursBack 24
    Assert-Equal $r.Findings.Count 1 'findings'
}
$tests['a busy log does not hide the incident'] = {
    $t = (Get-Date).AddHours(-10)
    $global:EF.Events = @(New-TestEvent System 'disk' 7 2 $t @('\Device\Harddisk0\DR0')) +
        @(1..30 | ForEach-Object { New-TestEvent System 'Noise' 1 2 (Get-Date).AddMinutes(-$_) })
    $r = & $finder -LogName System -Offline -AsObject -IncidentTime $t -MaxEventsPerLog 10
    Assert-Equal @($r.Findings | Where-Object Provider -eq 'disk').Count 1 'incident event'
    Assert-Equal @($r.Findings | Where-Object Provider -eq 'Noise')[0].Count 10 'noise count'
}
$tests['future incident is refused'] = { Assert-Throws { & $finder -LogName System -Offline -AsObject -IncidentTime (Get-Date).AddDays(1) } 'future' }
$tests['wildcard channels expand'] = {
    $global:EF.Logs = @([pscustomobject]@{LogName='App-One';IsEnabled=$true;LogType='Operational';RecordCount=1},[pscustomobject]@{LogName='App-Two';IsEnabled=$false;LogType='Operational';RecordCount=1})
    $global:EF.Events = @(New-TestEvent 'App-One' 'X' 5 2 (Get-Date).AddHours(-1))
    $r = & $finder -LogName 'App-*' -Offline -AsObject
    Assert-Equal $r.Findings[0].Log 'App-One' 'log'
    Assert-Equal $r.Coverage.Count 1 'coverage rows'
}
$tests['default discovery skips empty and trace channels'] = {
    $global:EF.Logs = @(
        [pscustomobject]@{LogName='System';IsEnabled=$true;LogType='Administrative';RecordCount=5}
        [pscustomobject]@{LogName='Quiet';IsEnabled=$true;LogType='Operational';RecordCount=0}
        [pscustomobject]@{LogName='Trace';IsEnabled=$true;LogType='Debug';RecordCount=5}
        [pscustomobject]@{LogName='Unknown';IsEnabled=$true;LogType='Operational';RecordCount=$null})
    $r = & $finder -Offline -AsObject -SkipHealthChecks
    Assert-Equal (@($r.Coverage | Sort-Object Log | ForEach-Object { "$($_.Log)=$($_.Status)" }) -join ';') 'Quiet=Empty;System=No matches;Trace=Trace channel skipped;Unknown=No matches' 'coverage'
}
$tests['audit failures are collected for sign-in symptoms'] = {
    $global:EF.Events = @(New-TestEvent Security 'Microsoft-Windows-Security-Auditing' 4625 0 (Get-Date).AddHours(-1) @() @{SubStatus='0xc000006a';LogonType='2'} 4503599627370496)
    $r = & $finder -LogName Security -Offline -AsObject -Symptom 'login failed'
    Assert-Equal $r.Findings[0].EventId 4625 'event'
    Assert-Equal $r.Findings[0].Level 2 'level'
    Assert-Equal $r.Findings[0].Facts['SubStatus'] '0xc000006a' 'substatus'
}
$tests['evtx file is read and live logs are not'] = {
    $path = Get-TestPath '.evtx'
    Set-Content -LiteralPath $path -Value 'stand-in'
    $path = (Get-Item -LiteralPath $path).FullName
    $global:EF.Events = @(
        New-TestEvent System 'disk' 7 2 (Get-Date).AddHours(-1) @('\Device\Harddisk1\DR1') @{} 0 $path
        New-TestEvent System 'Live' 1 2 (Get-Date).AddHours(-1))
    $r = & $finder -EvtxPath $path -Offline -AsObject
    Assert-Equal $r.Findings.Count 1 'findings'
    Assert-Equal $r.Findings[0].Provider 'disk' 'provider'
}
$tests['stack traces inherit the line above'] = {
    $path = Get-TestPath '.log'
    $old = (Get-Date).AddDays(-30).ToString('yyyy-MM-dd HH:mm:ss')
    $new = (Get-Date).AddHours(-1).ToString('yyyy-MM-dd HH:mm:ss')
    @("$old ERROR old",'  ---> System.IO.IOException: old trace',"$new ERROR new",'  ---> System.TimeoutException: new trace') | Set-Content -LiteralPath $path
    $r = & $finder -LogName System -Offline -AsObject -ApplicationLogPath $path
    Assert-Equal (@($r.Findings | ForEach-Object Signature | Sort-Object) -join ',') 'TimeoutException,Unclassified error' 'signatures'
    Assert-Equal (@($r.Findings | Where-Object Undated).Count) 0 'undated'
}
$tests['info lines that mention failure are ignored'] = {
    $path = Get-TestPath '.log'
    $t = (Get-Date).AddHours(-1).ToString('yyyy-MM-dd HH:mm:ss')
    @("$t INFO 0 failed","$t, Info  CBS  no error","$t ERROR disk full") | Set-Content -LiteralPath $path
    $r = & $finder -LogName System -Offline -AsObject -ApplicationLogPath $path
    Assert-Equal $r.Findings.Count 1 'findings'
    Assert-Equal $r.Findings[0].Count 1 'count'
}
$tests['UTC logs are handled when asked'] = {
    $path = Get-TestPath '.log'
    $utc = [datetime]::UtcNow.AddMinutes(-90)
    "$($utc.ToString('yyyy-MM-dd HH:mm:ss')) ERROR x" | Set-Content -LiteralPath $path
    $r = & $finder -LogName System -Offline -AsObject -ApplicationLogPath $path -ApplicationLogUtc
    Assert-Equal $r.Findings.Count 1 'findings'
    Assert-True ([Math]::Abs(($r.Findings[0].LastSeen - $utc.ToLocalTime()).TotalSeconds) -lt 2) 'time'
}
$tests['JSON lines with numeric levels are read'] = {
    $path = Get-TestPath '.jsonl'
    $t = [datetime]::UtcNow.AddHours(-1).ToString('o')
    @("{`"time`":`"$t`",`"level`":50,`"msg`":`"bad`"}","{`"time`":`"$t`",`"level`":30,`"msg`":`"error free`"}",'not json') | Set-Content -LiteralPath $path
    $r = & $finder -LogName System -Offline -AsObject -ApplicationLogPath $path
    Assert-Equal $r.Findings.Count 1 'findings'
    Assert-Equal $r.Findings[0].Count 1 'count'
}
$tests['private exception names stay local'] = {
    $path = Get-TestPath '.log'
    'ERROR AcmeSecretLedgerException thrown' | Set-Content -LiteralPath $path
    $global:EF.Reply = [pscustomobject]@{results=@();items=@()}
    $r = & $finder -LogName System -AsObject -ApplicationLogPath $path -ApplicationRepository 'a/b'
    Assert-Equal $r.Findings[0].Signature 'AcmeSecretLedgerException' 'signature'
    Assert-Equal $global:EF.Calls.Count 0 'web calls'
}
$tests['evidence IDs are stable between runs'] = {
    $one = New-TestEvent System 'A' 1 2 (Get-Date).AddHours(-1)
    $global:EF.Events = @($one)
    $first = (& $finder -LogName System -Offline -AsObject).Findings[0].EvidenceId
    $global:EF.Events = @($one; 1..5 | ForEach-Object { New-TestEvent System 'B' 2 1 (Get-Date).AddMinutes(-$_) })
    $second = (& $finder -LogName System -Offline -AsObject).Findings | Where-Object Provider -eq 'A'
    Assert-Equal $second.EvidenceId $first 'ID'
}
$tests['baseline marks new, recurring, and not seen'] = {
    $path = Get-TestPath '.json'
    $a = New-TestEvent System 'A' 1 2 (Get-Date).AddHours(-1); $b = New-TestEvent System 'B' 2 2 (Get-Date).AddHours(-1); $c = New-TestEvent System 'C' 3 2 (Get-Date).AddHours(-1)
    $global:EF.Events = @($a,$b)
    $null = & $finder -LogName System -Offline -AsObject -JsonPath $path
    $global:EF.Events = @($b,$c)
    $r = & $finder -LogName System -Offline -AsObject -BaselinePath $path
    Assert-Equal (@($r.BaselineComparison.Items | Sort-Object Provider | ForEach-Object { "$($_.Provider)=$($_.State)" }) -join ';') 'A=Not seen;B=Recurring;C=New' 'states'
    Assert-Equal $r.Findings[0].Provider 'C' 'new finding ranks first'
    $r = & $finder -LogName Denied -Offline -AsObject -BaselinePath $path
    Assert-Equal (@($r.BaselineComparison.Items | ForEach-Object State | Sort-Object -Unique) -join ',') 'Not comparable' 'unread log'
}
$tests['existing JSON path fails before collection'] = {
    $path = Get-TestPath '.json'
    Set-Content -LiteralPath $path -Value 'keep'
    Assert-Throws { & $finder -LogName System -Offline -AsObject -JsonPath $path } 'already exists'
    Assert-Equal (Get-Content -LiteralPath $path) 'keep' 'file content'
}
$tests['JSON dates are ISO 8601'] = {
    $path = Get-TestPath '.json'
    $global:EF.Events = @(New-TestEvent System 'A' 1 2 (Get-Date).AddHours(-1))
    $null = & $finder -LogName System -Offline -AsObject -JsonPath $path
    $text = [IO.File]::ReadAllText($path)
    Assert-True ($text -notmatch 'Date\(') 'found a /Date()/ value'
    Assert-True ($text -match '"CollectedAt":\s*"\d{4}-\d\d-\d\dT') 'CollectedAt is not ISO'
}
$tests['case runs from first check to resolved'] = {
    $path = Get-TestPath '.json'
    $first = & $finder -LogName System -Offline -AsObject -CasePath $path -Symptom 'PC restarted'
    Assert-True (-not $first.NextCheck.EvidenceId) 'first check should be general'
    $global:EF.Events = @(New-TestEvent System 'Microsoft-Windows-Kernel-Power' 41 1 (Get-Date).AddHours(-1) @(0) @{BugcheckCode='0'})
    $second = & $finder -LogName System -Offline -AsObject -CasePath $path -Symptom 'PC restarted'
    Assert-True $second.NextCheck.EvidenceId 'specific check should replace the general one'
    Assert-Equal $second.Case.History[0].Result 'Superseded' 'history'
    Assert-Equal @($second.Case.Runs).Count 2 'runs'
    Assert-Throws { & $finder -CasePath $path -CheckId $second.NextCheck.Id -Result RetestPassed -AsObject } 'diagnostic check'
    $c = & $finder -CasePath $path -CheckId $second.NextCheck.Id -Result Observed -AsObject
    Assert-Equal $c.NextCheck.Kind 'Corroborate' 'kind'
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result Observed -AsObject
    Assert-Equal $c.NextCheck.Kind 'Retest' 'kind'
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result RetestPassed -Observation 'Ran 24 h' -AsObject
    Assert-Equal $c.Status 'Open' 'status after one retest'
    $c = & $finder -CasePath $path -CheckId $c.NextCheck.Id -Result RetestPassed -Observation 'Ran 48 h' -AsObject
    Assert-Equal $c.Decision 'COMMIT' 'decision'
    Assert-Equal $c.Status 'Resolved' 'status'
}
$tests['resumed case keeps its incident time'] = {
    $path = Get-TestPath '.json'
    $t = (Get-Date).AddHours(-5)
    $null = & $finder -LogName System -Offline -AsObject -CasePath $path -IncidentTime $t
    $r = & $finder -LogName System -Offline -AsObject -CasePath $path
    Assert-True ([Math]::Abs(($r.IncidentTime - $t).TotalSeconds) -lt 1) "incident was $($r.IncidentTime)"
}
$tests['NoEventDetail removes messages and fields'] = {
    $global:EF.Events = @(New-TestEvent System 'Microsoft-Windows-Kernel-Power' 41 1 (Get-Date).AddHours(-1) @(0) @{BugcheckCode='0'})
    $r = & $finder -LogName System -Offline -AsObject -NoEventDetail -Symptom 'restarted'
    Assert-True (-not $r.Findings[0].Excerpt -and -not $r.Findings[0].Facts -and -not $r.RestartAssessment.Records[0].Facts) 'detail was present'
}
$tests['local model works without a key and gets no messages'] = {
    $global:EF.Events = @(New-TestEvent Application 'Application Error' 1000 2 (Get-Date).AddHours(-1) @('secretapp.exe','1','2','m.dll','1','2','c0000005'))
    $plan = '{"hypothesis":"h","evidenceStatus":"insufficient","evidenceIds":[],"sourceUrls":[],"nextCheck":"NEXT","expected":"e","ifObserved":"o","ifAbsent":"a"}'
    $fence = '```'
    $arguments = @{LogName='Application';AsObject=$true;DeepResearch=$true;ChatModel='m';ChatEndpoint='http://localhost:11434/v1/chat/completions';ChatApiKeyVariable='EF_NO_SUCH_KEY'}
    $global:EF.Reply = [pscustomobject]@{results=@();choices=@([pscustomobject]@{message=[pscustomobject]@{content="${fence}json`n$($plan.Replace('NEXT','Read the log'))`n$fence"}})}
    $r = & $finder @arguments
    Assert-Equal $r.DeepResearch.Status 'Candidate guidance returned' "status ($($r.DeepResearch.Detail))"
    $chat = @($global:EF.Calls | Where-Object Uri -like '*chat/completions')[0]
    Assert-True ([Text.Encoding]::UTF8.GetString($chat.Body) -notmatch 'secretapp|Message for') 'event detail was sent'
    Assert-True (-not $chat.Headers.ContainsKey('Authorization')) 'an empty key was sent'
    $global:EF.Reply.choices[0].message.content = $plan.Replace('NEXT','Run sfc /scannow')
    $r = & $finder @arguments
    Assert-Equal $r.DeepResearch.Status 'Chat response failed validation' 'changing command'
    Assert-Throws { & $finder -DeepResearch -ChatModel m -ChatEndpoint 'http://example.com/v1/chat/completions' } 'HTTPS'
}
$tests['failed lookups say why'] = {
    $global:EF.Events = @(New-TestEvent System 'A' 1 2 (Get-Date).AddHours(-1))
    $global:EF.WebError = 'simulated outage'
    $r = & $finder -LogName System -AsObject
    Assert-Equal $r.Findings[0].LookupStatus 'Search unavailable' 'status'
    Assert-True ($r.Findings[0].LookupDetail -match 'outage') 'detail'
}
$tests['console output completes'] = {
    $global:EF.Events = @(New-TestEvent System 'Microsoft-Windows-Kernel-Power' 41 1 (Get-Date).AddHours(-1) @(0) @{BugcheckCode='0'})
    $errorCount = $Error.Count
    $null = & $finder -LogName System,Denied -Offline -Symptom 'restarted' -IncidentTime (Get-Date).AddHours(-1) *>&1
    $new = @($Error | Select-Object -First ([Math]::Max(0,$Error.Count-$errorCount)) | Where-Object { "$_" -notmatch 'simulated' })
    Assert-Equal $new.Count 0 "errors ($($new -join ' | '))"
}

function Invoke-Suite {
    param([string]$Text,[string[]]$Only,[switch]$Quiet)
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $Text = $Text.Replace('if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {','if ($false) {')
    }
    $finder = Join-Path $work ([guid]::NewGuid().ToString('N') + '.ps1')
    [IO.File]::WriteAllText($finder,$Text,[Text.UTF8Encoding]::new($false))
    foreach ($name in $tests.Keys) {
        if ($Only -and $Only -notcontains $name) { continue }
        $global:EF.Events = @(); $global:EF.Logs = @(); $global:EF.Reply = $null; $global:EF.WebError = $null; $global:EF.Calls = @()
        $failure = $null
        try { $null = & $tests[$name] } catch { $failure = "$_" + $(if ($_.InvocationInfo) { " [line $($_.InvocationInfo.ScriptLineNumber)]" }) }
        if (-not $Quiet) {
            if ($failure) { Write-Host "FAIL  $name`n      $failure" -ForegroundColor Red } else { Write-Host "ok    $name" }
        }
        if ($failure) { $name }
    }
}

$exitCode = 1
try {
    if (-not (Test-Path -LiteralPath $ScriptPath)) { throw "ErrorFinder.ps1 is not in this folder. Extract the whole zip file and run the tests from there." }
    Write-Host "PowerShell $($PSVersionTable.PSVersion) | $ScriptPath"
    $source = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ScriptPath).ProviderPath)
    $failed = @(Invoke-Suite $source)
    Write-Host ("{0} of {1} tests passed" -f ($tests.Count - $failed.Count),$tests.Count)
    $missed = 0
    if (-not $failed.Count -and -not $SkipPlantedDefects) {
        $defects = @(
            @{Test='tail limit counts each line once'; Old='                    $lines++'; New='                    $lines++; $lines++'}
            @{Test='related service events corroborate each other'; Old='($finding in $Findings)'; New='($finding in @($Findings | Select-Object -First 1))'}
            @{Test='incident before the window is still collected'; Old='{ $startTime = $incident.AddMinutes(-$TimelineMinutes) }'; New='{ }'}
            @{Test='a busy log does not hide the incident'; Old='$records += $extra'; New='$null = $extra'}
            @{Test='stack traces inherit the line above'; Old='{ $when = $lastWhen }'; New='{ }'}
            @{Test='requested restart is found'; Old='Id=@(41,46,1001,1074,6008)'; New='Id=@(41,46,1001,6008)'}
            @{Test='private exception names stay local'; Old='Searchable=$code.Success;'; New='Searchable=$true;'}
            @{Test='baseline marks new, recurring, and not seen'; Old="if (`$baseRead -notcontains `$place) { 'Not comparable' }"; New="if (`$true) { 'Not comparable' }"}
            @{Test='case runs from first check to resolved'; Old='if ($pass -lt $required)'; New='if ($false)'}
            @{Test='inconclusive is not a rejection'; Old="if (`$Outcome -eq 'Absent') {"; New="if (`$Outcome -ne 'Observed') {"}
            @{Test='random scenarios match the reference model'; Old='Setbacks -ge 3'; New='Setbacks -ge 2'}
            @{Test='close rivals are tested in turn'; Old='[int]$old.Reopened -lt 5'; New='$false'}
            @{Test='rule evidence logged as a warning is read'; Old='$readRuleWarnings = -not $IncludeWarnings -and -not $EventId'; New='$readRuleWarnings = $false'}
            @{Test='vendor storage driver resets are recognized'; Old='$EventId -eq 129 -and $DeviceReset'; New='$false'}
            @{Test='low-ranked evidence still becomes a cause'; Old='Get-FwddCandidate @($ranked)'; New='Get-FwddCandidate $findings'}
            @{Test='a failed fix keeps a supported cause'; Old='[int]$candidate.FixTries -lt 4'; New='$false'}
            @{Test='disagreeing checks get a tie-break'; Old='[int]$candidate.Against -lt 2'; New='[int]$candidate.Against -lt 1'}
            @{Test='an unclear retest repeats only the retest'; Old='[int]$candidate.Unclear -lt 2'; New='$false'}
            @{Test='evidence near another occurrence is found'; Old='foreach ($time in $occurrences)'; New='foreach ($time in @($incident))'}
            @{Test='decimal and hexadecimal codes are recognized'; Old='$number += 4294967296'; New='$number += 0'}
            @{Test='online search uses the short name and error code'; Old='$query += " $($Finding.ErrorCode)"'; New='$query += ""'}
            @{Test='personal data is hidden unless requested'; Old="'<account id>'"; New="'$0'"}
            @{Test='a fault outranks noisy operational channels'; Old='if ($fault) { $score += 15;'; New='if ($fault) { $score += 0;'}
            @{Test='a color-coded report is saved beside the script'; Old='[Net.WebUtility]::HtmlEncode([string]$Value)'; New='[string]$Value'}
            @{Test='patch state is judged'; Old='[int]$Facts.Revision -lt $need'; New='$false'}
            @{Test='the cause of failed updates is found'; Old='$offset -gt 300'; New='$true'}
            @{Test='the cause of failed updates is found'; Old='elseif (-not $have.Count)'; New='elseif ($false)'}
            @{Test='an expired Windows version is reported'; Old='elseif ($Now -gt $ends)'; New='elseif ($false)'}
            @{Test='the computer maker is found when the BIOS field is blank'; Old="|NucBox'='GMKtec'"; New="'='GMKtec'"}
            @{Test='the chatbot file holds what is needed and hides websites'; Old='$finding.Provider -match ''DNS'''; New='$false'}
            @{Test='the cause of failed updates is found'; Old='$Connection.EccRoot -eq $false'; New='$false'}
            @{Test='each problem is explained with an expected result'; Old='& $seen ''Schannel'' @(36884)'; New='$false'}
            @{Test='storage, CPU and RAM are judged'; Old='$bad -gt 0 -and'; New='$false -and'}
            @{Test='security events are explained'; Old='$_.ProviderName -eq $owner'; New='$true'}
            @{Test='ordinary .NET messages are not crashes'; Old='$EventId -eq 1000) { return $false }'; New='$EventId -eq 1000) { }'}
            @{Test='an early retest pass is refused'; Old='-and $check.NotBefore -and'; New='-and $false -and'}
        )
        foreach ($defect in $defects) {
            if (-not $source.Contains($defect.Old)) { $missed++; Write-Host "MISSING TARGET  $($defect.Test)" -ForegroundColor Red; continue }
            $caught = @(Invoke-Suite $source.Replace($defect.Old,$defect.New) -Only $defect.Test -Quiet).Count -gt 0
            if ($caught) { Write-Host "caught  planted defect: $($defect.Test)" }
            else { $missed++; Write-Host "MISSED  planted defect: $($defect.Test)" -ForegroundColor Red }
        }
        Write-Host ("{0} of {1} planted defects caught" -f ($defects.Count - $missed),$defects.Count)
    }
    if (-not $failed.Count -and -not $missed) { $exitCode = 0 }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Variable -Name EF -Scope Global -ErrorAction SilentlyContinue
}
exit $exitCode
