<#
.SYNOPSIS
Read-only inventory of standard vSphere port groups and host network adapters.
.NOTES
Portfolio adaptation of supplied Untitled16.ps1; original authorship not established.
Requires VMware PowerCLI and an existing authorized VIServer connection.
#>
#Requires -Modules VMware.VimAutomation.Core
[CmdletBinding()]
param()
foreach ($pg in Get-VirtualPortGroup -Standard -ErrorAction Stop) {
    try {
        foreach ($adapter in Get-VMHostNetworkAdapter -PortGroup $pg -ErrorAction Stop) {
            [pscustomobject]@{
                ClusterOrParent = [string]$adapter.VMHost.Parent
                VMHost = [string]$adapter.VMHost
                Adapter = $adapter.Name
                IPAddress = $adapter.IP
                SubnetMask = $adapter.SubnetMask
                PortGroup = $pg.Name
                VirtualSwitch = $pg.VirtualSwitch.Name
                VlanId = $pg.VlanId
            }
        }
    } catch {
        Write-Error -ErrorAction Continue "Adapter inventory failed for $($pg.Name): $_"
    }
}
