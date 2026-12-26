# Silver Wins | CYMBA PowerShell Infrastructure Toolkit
# Adapted from Bart Kuppens (bkuppens), copyright 2016, MIT.
# See LICENSE.upstream.md in this directory.
# AI-assisted modernization; Windows PowerShell 5.1 / on-premises SharePoint.
# Static review only; live farm validation pending.
#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SiteUrl)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1 on a SharePoint farm server.' }
if (-not (Get-PSSnapin Microsoft.SharePoint.PowerShell -ErrorAction SilentlyContinue)) { Add-PSSnapin Microsoft.SharePoint.PowerShell }
$site = Get-SPSite -Identity $SiteUrl
try {
    $counts = @{}
    foreach ($web in $site.AllWebs) {
        try {
            $key = '{0}#{1}' -f $web.WebTemplate, $web.Configuration
            $counts[$key] = 1 + [int]$counts[$key]
        } finally { $web.Dispose() }
    }
    foreach ($key in ($counts.Keys | Sort-Object)) {
        [pscustomobject]@{ Site = $SiteUrl; Template = $key; Count = $counts[$key] }
    }
} finally { $site.Dispose() }
