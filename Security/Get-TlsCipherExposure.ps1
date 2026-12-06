#Requires -Version 5.1
<#
.SYNOPSIS
Read-only local Windows Schannel configuration and cipher inventory.
.NOTES
Independent AI-assisted implementation commissioned by J.C. Glover.
Configuration evidence only; does not prove remote endpoint exploitability.
Run locally on authorized Windows hosts. Integration testing pending.
#>
[CmdletBinding()]
param()
$base='HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
foreach($protocol in @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3')){
    foreach($role in @('Client','Server')){
        $path=Join-Path (Join-Path $base $protocol) $role
        try {
            if(Test-Path -LiteralPath $path -ErrorAction Stop){
                $p=Get-ItemProperty -LiteralPath $path -ErrorAction Stop
                [pscustomobject]@{Computer=$env:COMPUTERNAME;Check='Protocol';Name=$protocol;Role=$role;Enabled=$p.Enabled;DisabledByDefault=$p.DisabledByDefault;Status='ExplicitKeyPresent';Review=($protocol -in @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1') -and $p.Enabled -ne 0)}
            }else{
                [pscustomobject]@{Computer=$env:COMPUTERNAME;Check='Protocol';Name=$protocol;Role=$role;Enabled=$null;DisabledByDefault=$null;Status='OSDefaultOrUnspecified';Review=$true}
            }
        }catch{[pscustomobject]@{Computer=$env:COMPUTERNAME;Check='Protocol';Name=$protocol;Role=$role;Status='Failed';Error=$_.Exception.Message}}
    }
}
try {
    Get-TlsCipherSuite -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{Computer=$env:COMPUTERNAME;Check='CipherSuite';Name=$_.Name;Status='Enumerated';Review=($_.Name -match '3DES|DES_CBC|RC4|_NULL_')}
    }
}catch{[pscustomobject]@{Computer=$env:COMPUTERNAME;Check='CipherSuite';Status='FailedOrUnsupported';Error=$_.Exception.Message}}
