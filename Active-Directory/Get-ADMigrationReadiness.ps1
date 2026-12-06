#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
Collect evidence for AD migration planning without modifying the directory.
.NOTES
Independent AI-assisted implementation commissioned by J.C. Glover.
Original discovery concept supplied with bahnhacker/bpstephenson attribution.
Run with authorized directory read access. Reports are sensitive. Integration testing pending.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$DomainController)
$checks=[ordered]@{
    Forest={ Get-ADForest -Server $DomainController -ErrorAction Stop | Select-Object Name,ForestMode,Domains,SchemaMaster,DomainNamingMaster,GlobalCatalogs }
    Domain={ Get-ADDomain -Server $DomainController -ErrorAction Stop | Select-Object DNSRoot,DomainMode,PDCEmulator,RIDMaster,InfrastructureMaster }
    Controllers={ Get-ADDomainController -Filter * -Server $DomainController -ErrorAction Stop | Select-Object HostName,Site,OperatingSystem,IsGlobalCatalog,IsReadOnly }
    Trusts={ Get-ADTrust -Filter * -Server $DomainController -ErrorAction Stop | Select-Object Name,Direction,TrustType,ForestTransitive,SelectiveAuthentication }
    ReplicationFailures={ Get-ADReplicationFailure -Target $DomainController -Scope Server -ErrorAction Stop | Select-Object Server,Partner,FailureCount,FirstFailureTime,LastError }
    ReplicationPartners={ Get-ADReplicationPartnerMetadata -Target $DomainController -Scope Server -ErrorAction Stop | Select-Object Server,Partner,LastReplicationSuccess,LastReplicationResult,ConsecutiveReplicationFailures }
}
foreach($check in $checks.GetEnumerator()){
    try {
        [pscustomobject]@{Target=$DomainController;Check=$check.Key;Status='Collected';Data=@(& $check.Value);Error=$null;CollectedUtc=[datetime]::UtcNow}
    } catch {
        [pscustomobject]@{Target=$DomainController;Check=$check.Key;Status='Failed';Data=@();Error=$_.Exception.Message;CollectedUtc=[datetime]::UtcNow}
    }
}
# Collection success is not a migration approval. Validate all domains and controllers separately.
