<#
.SYNOPSIS
Collect native DCDiag DNS diagnostics from explicitly selected domain controllers.
.NOTES
Portfolio adaptation of supplied get-dcdiag.ps1; original authorship not established.
Preserves raw output rather than inferring a pass from missing summary fields.
Requires Windows RSAT DCDiag and authorized access.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$DomainController,
    [ValidateSet('DnsBasic','DnsForwarders','DnsDelegation','DnsDynamicUpdate','DnsRecordRegistration','DnsResolveExtName','DnsAll')]
    [string]$DnsTest = 'DnsBasic'
)
$tool = Get-Command dcdiag.exe -CommandType Application -ErrorAction Stop
foreach ($dc in $DomainController) {
    try {
        $output = & $tool.Source "/s:$dc" '/test:DNS' "/$DnsTest" 2>&1
        $exitCode = $LASTEXITCODE
        [pscustomobject]@{
            DomainController = $dc
            Test = $DnsTest
            ExitCode = $exitCode
            DiagnosticOutput = ($output | Out-String)
            CollectedUtc = [datetime]::UtcNow
        }
    } catch {
        Write-Error -ErrorAction Continue "DCDiag failed for ${dc}: $_"
    }
}
