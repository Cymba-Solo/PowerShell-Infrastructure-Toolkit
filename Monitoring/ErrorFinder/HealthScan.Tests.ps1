#Requires -Version 5.1
<#
.SYNOPSIS
Tests HealthScan.ps1 with made-up results. Changes nothing and runs no real health check.
.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File .\HealthScan.Tests.ps1
#>
[CmdletBinding()]
param()
$failed = 0; $ran = 0
function Test-Case {
    param([string]$Name,[scriptblock]$Body)
    $script:ran++
    try { & $Body; Write-Host "ok    $Name" } catch { $script:failed++; Write-Host "FAIL  $Name`n      $_ [line $($_.InvocationInfo.ScriptLineNumber)]" -ForegroundColor Red }
}
function Assert-Same { param($Actual,$Expected,[string]$What)
    if ("$Actual" -ne "$Expected") { throw "$What expected '$Expected' but was '$Actual'" }
}
foreach ($file in 'ErrorFinder.ps1','HealthScan.ps1') {
    $tokens = $null; $problems = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $file),[ref]$tokens,[ref]$problems)
    if ($problems.Count) { Write-Host "FAIL  $file has a syntax error: $($problems[0])" -ForegroundColor Red; exit 1 }
    $definitions = @($tree.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] },$false))
    foreach ($definition in $definitions) {
        if (Get-Alias -Name $definition.Name -ErrorAction SilentlyContinue) { $failed++; Write-Host "FAIL  $($definition.Name) is hidden by a built-in alias" -ForegroundColor Red }
    }
    . ([scriptblock]::Create((@($definitions | ForEach-Object { $_.Extent.Text }) -join "`n")))
}
$facts = [pscustomobject]@{Roles=[pscustomobject]@{Domain=$false;Virtual=$false;Summary='Physical workstation'};Hardware=$null;Logs=@();Updates=$null}
function New-Fake {
    param([string]$Id,[scriptblock]$Run,[bool]$Admin = $false,[bool]$Online = $false)
    @{Id=$Id;Area=1;Name="Check $Id";Admin=$Admin;Online=$Online;Source='Test';Fix='Do this';Risk='Low';Undo='Yes';Approval='No';Link='';Verify='Again';Run=$Run}
}
function New-State { param([string]$Id,[string]$Status,$Value) [pscustomobject]@{CheckId=$Id;Status=$Status;Value=$Value;Trend=$null} }

Test-Case 'every check is complete and has its own ID' {
    $all = @(Get-HealthCheckList)
    if ($all.Count -lt 60) { throw "only $($all.Count) checks" }
    Assert-Same (@($all | ForEach-Object { $_.Id } | Sort-Object -Unique).Count) $all.Count 'unique IDs'
    foreach ($check in $all) {
        foreach ($field in 'Id','Area','Name','Source','Risk','Undo','Approval','Verify','Run') { if (-not $check[$field]) { throw "$($check.Id) lacks $field" } }
        if ($check.Id -ne 'OS-01' -and -not $check.Fix) { throw "$($check.Id) lacks an action" }
        if ($check.Link -and $check.Link -notmatch '^https://(learn|support)\.microsoft\.com/') { throw "$($check.Id) has an unexpected link" }
    }
}
Test-Case 'all 33 areas are accounted for' {
    $covered = @(@(Get-HealthCheckList | ForEach-Object { $_.Area }) + @(Get-RoleModule | ForEach-Object { $_.Area }) + @(22,29,30,31,32) | Sort-Object -Unique)
    Assert-Same $covered.Count 33 'areas'
    Assert-Same (Get-CheckArea).Count 33 'area names'
}
Test-Case 'a failing check is never healthy' {
    Assert-Same (Invoke-HealthCheck (New-Fake 'A' { throw 'broken' }) $true $false).Status 'Collection failed' 'error'
    Assert-Same (Invoke-HealthCheck (New-Fake 'B' { }) $true $false).Status 'Unknown' 'no answer'
    Assert-Same (Invoke-HealthCheck (New-Fake 'C' { New-Reading 'Great' 'x' }) $true $false).Status 'Unknown' 'invalid status'
    Assert-Same (Invoke-HealthCheck (New-Fake 'D' { New-Reading Healthy 'x' } $true) $false $false).Status 'Not tested' 'needs administrator'
    Assert-Same (Invoke-HealthCheck (New-Fake 'E' { New-Reading Healthy 'x' } $false $true) $true $true).Status 'Not tested' 'offline'
    Assert-Same (Invoke-HealthCheck (New-Fake 'F' { New-Reading Healthy 'x' 'y' 1 }) $true $false).Status 'Healthy' 'good check'
}
Test-Case 'advice appears only when something needs attention' {
    $bad = Invoke-HealthCheck (New-Fake 'A' { New-Reading Critical 'x' 'y' 9 }) $true $false
    Assert-Same "$($bad.RecommendedAction)|$($bad.SolutionLevel)" 'Do this|General advice, no source attached' 'bad'
    $good = Invoke-HealthCheck (New-Fake 'B' { New-Reading Healthy 'x' 'y' 1 }) $true $false
    Assert-Same "$($good.RecommendedAction)" '' 'good'
}
Test-Case 'one upstream fault is named first' {
    $found = @(Get-SharedCause @((New-State 'DNS-01' 'Collection failed'),(New-State 'NET-04' 'Critical'),(New-State 'TIME-01' 'Collection failed'),(New-State 'NET-01' 'Healthy')))
    Assert-Same "$($found[0].Cause): $($found[0].Explains -join ',')" 'DNS name lookups: NET-04,TIME-01' 'DNS'
    $found = @(Get-SharedCause @((New-State 'NET-01' 'Critical'),(New-State 'DNS-01' 'Critical'),(New-State 'NET-04' 'Critical')))
    Assert-Same $found[0].Cause 'Network connection' 'network before DNS'
    Assert-Same (@(Get-SharedCause @((New-State 'DNS-01' 'Healthy'),(New-State 'NET-04' 'Critical'))).Count) 0 'no invented cause'
}
Test-Case 'trends compare with the earlier scan' {
    $now = @((New-State 'A' 'Critical' 5),(New-State 'B' 'Healthy' 1),(New-State 'C' 'Not tested'),(New-State 'D' 'Healthy'))
    Set-CheckTrend $now ([pscustomobject]@{Results=@((New-State 'A' 'Healthy' 1),(New-State 'B' 'Warning' 3),(New-State 'C' 'Healthy'))})
    Assert-Same (@($now | ForEach-Object Trend) -join '; ') 'Worse (1 then 5); Better (3 then 1); Not comparable; New check' 'trend'
}
Test-Case 'dates from the update history are judged by age' {
    $facts.Updates = [pscustomobject]@{Answers=@(
        [pscustomobject]@{Question='old';Answer=[datetime]::Now.AddDays(-90).ToString('yyyy-MM-dd');Detail=''}
        [pscustomobject]@{Question='new';Answer=[datetime]::Now.AddDays(-3).ToString('yyyy-MM-dd');Detail=''}
        [pscustomobject]@{Question='no';Answer='No';Detail=''})}
    Assert-Same (@('old','new','no' | ForEach-Object { (UpdateAnswer $_).Status }) -join ',') 'Critical,Healthy,Critical' 'status'
}
Test-Case 'update data that could not be read is not healthy' {
    $facts.Updates = [pscustomobject]@{Answers=@();Issues=@([pscustomobject]@{Level='Warning';Text='Could not read: update history.'})}
    $check = Get-HealthCheckList | Where-Object { $_.Id -eq 'UPD-06' }
    Assert-Same (Invoke-HealthCheck $check $true $false).Status 'Unknown' 'gap'
}
Test-Case 'the report is complete and encodes text' {
    $results = @(
        Invoke-HealthCheck (New-Fake 'A' { New-Reading Critical '<script>x</script>' 'y' 9 'evidence & more' }) $true $false
        Invoke-HealthCheck (New-Fake 'B' { New-Reading Healthy 'fine' 'y' 1 }) $true $false
        Invoke-HealthCheck (New-Fake 'C' { throw 'broken' }) $true $false)
    $page = New-HealthScanHtml ([pscustomobject]@{Finished='now';Seconds=1;Role='Physical workstation';Elevated=$false;SharedCauses=@([pscustomobject]@{Cause='DNS';Explains=@('A');Advice='Check'});Results=$results})
    if ($page -match '<script') { throw 'text was not encoded' }
    foreach ($text in '<div class="card critical">','<div class="card error">','Check this first: DNS','33. Specialized roles','Not run as administrator','</html>') { if (-not $page.Contains($text)) { throw "missing $text" } }
}
Write-Host "$($ran - $failed) of $ran tests passed"
exit $(if ($failed) { 1 } else { 0 })
