<#
.SYNOPSIS
Read-only Exchange server, database, replication, queue and certificate health inventory.
.NOTES
Independent AI-assisted toolkit implementation commissioned by J.C. Glover.
Inspired by the operational scope of Paul Cunningham's MIT-licensed Exchange health script; no original code reproduced.
Run in the authorized on-premises Exchange Management Shell. Integration testing pending.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string[]]$Server,[ValidateRange(1,365)][int]$CertificateWarningDays=30)
foreach($name in $Server){
    $checks=[ordered]@{
        Services={ Test-ServiceHealth -Server $name -ErrorAction Stop | Select-Object Role,RequiredServicesRunning,ServicesNotRunning }
        Databases={ Get-MailboxDatabaseCopyStatus -Server $name -ErrorAction Stop | Select-Object Name,Status,CopyQueueLength,ReplayQueueLength,ContentIndexState }
        Replication={ Test-ReplicationHealth -Identity $name -ErrorAction Stop | Select-Object Check,Result,Error }
        Queues={ Get-Queue -Server $name -ErrorAction Stop | Select-Object Identity,Status,MessageCount,NextHopDomain }
        Certificates={ Get-ExchangeCertificate -Server $name -ErrorAction Stop | Select-Object Thumbprint,Services,Status,NotAfter,@{n='Expiring';e={$_.NotAfter -le (Get-Date).AddDays($CertificateWarningDays)}} }
    }
    foreach($check in $checks.GetEnumerator()){
        try {
            $data=@(& $check.Value)
            [pscustomobject]@{Server=$name;Check=$check.Key;CollectionStatus='Collected';Data=$data;Error=$null;CollectedUtc=[datetime]::UtcNow}
        } catch {
            [pscustomobject]@{Server=$name;Check=$check.Key;CollectionStatus='FailedOrUnsupported';Data=@();Error=$_.Exception.Message;CollectedUtc=[datetime]::UtcNow}
        }
    }
}
