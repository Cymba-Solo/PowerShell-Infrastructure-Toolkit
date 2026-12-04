#Requires -Modules WebAdministration
<#
.SYNOPSIS
Plan or add selected IIS response headers without replacing existing values.
.NOTES
AI-assisted adaptation of supplied set-websecheader.ps1; original authorship unverified.
Defaults to preview only. Use -Apply to request changes, -WhatIf to preview.
Before applying, verify site compatibility and create a configuration backup.
The backup is server-wide; do not automatically restore over unrelated changes.
This is not a comprehensive security baseline.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SiteName,
    [switch]$Apply,
    [string]$ContentSecurityPolicy
)
$site = Get-Website -Name $SiteName -ErrorAction Stop
if (-not $site -or $site.Name -ne $SiteName) { throw 'Exact IIS website not found.' }
$filter = 'system.webServer/httpProtocol/customHeaders'
$headers = [ordered]@{
    'X-Content-Type-Options' = 'nosniff'
    'Referrer-Policy' = 'strict-origin-when-cross-origin'
}
if ($ContentSecurityPolicy) { $headers['Content-Security-Policy'] = $ContentSecurityPolicy }
$existing = @((Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $SiteName -Filter $filter -Name '.' -ErrorAction Stop).Collection)
$pending = @($headers.GetEnumerator() | Where-Object {
    $name = $_.Key
    -not ($existing | Where-Object { $_.name -eq $name })
})
$pending | ForEach-Object { [pscustomobject]@{ Site=$SiteName; Header=$_.Key; Value=$_.Value; Action='ProposedAdd' } }
if (-not $Apply -or $pending.Count -eq 0) { return }
if ($PSCmdlet.ShouldProcess($SiteName, 'Back up IIS configuration and add missing security headers')) {
    $backup = 'HeaderChange-' + [guid]::NewGuid().ToString('N')
    Backup-WebConfiguration -Name $backup -ErrorAction Stop
    Write-Verbose "IIS backup: $backup"
    try {
        foreach ($item in $pending) {
            Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $SiteName -Filter $filter -Name '.' -Value @{name=$item.Key;value=$item.Value} -ErrorAction Stop
        }
    } catch {
        throw "Header update failed; partial changes may exist. Review backup $backup and current configuration before recovery. $_"
    }
    [pscustomobject]@{ Site=$SiteName; Backup=$backup; Action='Applied'; HeadersAdded=$pending.Count }
}
