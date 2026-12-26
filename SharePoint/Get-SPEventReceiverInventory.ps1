# Silver Wins | CYMBA PowerShell Infrastructure Toolkit
# Adapted from Bart Kuppens (bkuppens), copyright 2016, MIT.
# See LICENSE.upstream.md in this directory.
# AI-assisted modernization; Windows PowerShell 5.1 / on-premises SharePoint.
# Static review only; live farm validation pending.
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SiteUrl,
    [string]$Assembly
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1 on a SharePoint farm server.' }
if (-not (Get-PSSnapin Microsoft.SharePoint.PowerShell -ErrorAction SilentlyContinue)) { Add-PSSnapin Microsoft.SharePoint.PowerShell }
$site = Get-SPSite -Identity $SiteUrl
try {
    foreach ($web in $site.AllWebs) {
        try {
            foreach ($list in $web.Lists) {
                foreach ($receiver in $list.EventReceivers) {
                    if ($Assembly -and $receiver.Assembly -ne $Assembly) { continue }
                    [pscustomobject]@{
                        Web = $web.Url; List = $list.Title; Id = $receiver.Id
                        Assembly = $receiver.Assembly; Class = $receiver.Class
                        Type = [string]$receiver.Type; Name = $receiver.Name
                        SequenceNumber = $receiver.SequenceNumber
                        Synchronization = [string]$receiver.Synchronization
                    }
                }
            }
        } finally { $web.Dispose() }
    }
} finally { $site.Dispose() }
