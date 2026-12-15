# PowerShell administration scenarios

Run these commands from the repository root with the prerequisites in the [toolkit README](../README.md#prerequisites-and-safeguards). Substitute authorized lab targets for the example hostnames, sites, and paths. The sample results use representative values to show what to inspect. They are separate from the toolkit's recorded validation status. Commands select the fields relevant to each task.

## Get-ADMigrationReadiness

Before a domain migration, check whether the selected controller reports replication failures. [Script](../Active-Directory/Get-ADMigrationReadiness.ps1)

```powershell
.\Active-Directory\Get-ADMigrationReadiness.ps1 -DomainController 'dc01.example.test' |
    Where-Object Check -eq 'ReplicationFailures' | Select-Object Status, @{Name='Items'; Expression={$_.Data.Count}}
```

**Example result** · Status=Collected, Items=0

Review partner metadata and repeat across the affected controllers before deciding on readiness.

## Get-EmptyADGroup

Find unused-group candidates in the migration staging OU. [Script](../Active-Directory/Get-EmptyADGroup.ps1)

```powershell
.\Active-Directory\Get-EmptyADGroup.ps1 -SearchBase 'OU=Staging,DC=example,DC=test' |
    Select-Object Name, GroupCategory
```

**Example result** · Name=Finance-Archive-Old, GroupCategory=Security

Check primary group membership, nested references and application dependencies before retiring any group.

## Get-DcDnsDiagnostic

Check a domain controller’s basic DNS health before investigating authentication delays. [Script](../DNS/Get-DcDnsDiagnostic.ps1)

```powershell
.\DNS\Get-DcDnsDiagnostic.ps1 -DomainController 'dc01.example.test' -DnsTest DnsBasic |
    Select-Object DomainController, ExitCode, DiagnosticOutput
```

**Example result** · DomainController=dc01.example.test, ExitCode=0

Read the native DiagnosticOutput for individual checks and warnings.

## Get-DNSInfrastructureAudit

Identify addresses shared by multiple host records before a DNS cutover. [Script](../DNS/Get-DNSInfrastructureAudit.ps1)

```powershell
.\DNS\Get-DNSInfrastructureAudit.ps1 -ComputerName 'dns01.example.test' -ZoneName 'example.test' |
    Select-Object Address, Count, ReviewSharedAddress, ReviewMixedAging
```

**Example result** · Address=192.0.2.25, Count=2, ReviewSharedAddress=True, ReviewMixedAging=True

Confirm whether the shared address and aging difference are intentional with the service owner.

## Get-SqlCpuInventory

Capture SQL edition and host core topology for migration sizing. [Script](../Database/Get-SqlCpuInventory.ps1)

```powershell
.\Database\Get-SqlCpuInventory.ps1 -SqlInstance 'sql01.example.test' |
    Select-Object Edition, ProcessorRecords, Cores, CoresPerProcessor
```

**Example result** · Edition=Standard Edition (64-bit), ProcessorRecords=2, Cores=16, CoresPerProcessor=8

Record the topology as a sizing input and compare it with workload measurements.

## Get-ExchangeInfrastructureHealth

Check queue depth before beginning an on-premises Exchange maintenance window. [Script](../Messaging/Get-ExchangeInfrastructureHealth.ps1)

```powershell
.\Messaging\Get-ExchangeInfrastructureHealth.ps1 -Server 'ex01.example.test' |
    Where-Object Check -eq 'Queues' | Select-Object -ExpandProperty Data | Select-Object Identity, Status, MessageCount
```

**Example result** · Identity=EX01\Submission, Status=Ready, MessageCount=37

Compare queue depth over time and investigate sustained growth before maintenance.

## Get-WindowsEventLogSummary

Collect restart-related event metadata after an unexpected Windows outage. [Script](../Monitoring/Get-WindowsEventLogSummary.ps1)

```powershell
.\Monitoring\Get-WindowsEventLogSummary.ps1 -LogName System -EventId 41,6008 -Since (Get-Date).AddDays(-7) |
    Select-Object Id, ProviderName, TimeCreated
```

**Example result** · Id=41, ProviderName=Microsoft-Windows-Kernel-Power, TimeCreated=2026-01-15 09:42

Correlate the timestamp with maintenance records and neighboring events to investigate the cause.

## Get-WindowsServerHealth

Compare collection status across hosts during a morning operations check. [Script](../Monitoring/Get-WindowsServerHealth.ps1)

```powershell
.\Monitoring\Get-WindowsServerHealth.ps1 -ComputerName 'app01.example.test','app02.example.test' -Hours 24 |
    Select-Object Computer, Check, Status
```

**Example result** · Computer=app01.example.test, Check=System, Status=Collected

Inspect the collected system metrics and event rows before classifying host health.

## Test-WebServiceHealth

Measure the HTTP response from an internal service endpoint after deployment. [Script](../Monitoring/Test-WebServiceHealth.ps1)

```powershell
.\Monitoring\Test-WebServiceHealth.ps1 -Uri 'https://app.example.test/health' |
    Select-Object StatusCode, ElapsedMs, Result
```

**Example result** · StatusCode=200, ElapsedMs=84, Result=HTTP success

Compare HEAD response timing with the baseline and use a functional check to confirm the application workflow.

## Get-EnterprisePatchInventory

Confirm that a target KB appears in the host’s recent QFE inventory. [Script](../Patch-Management/Get-EnterprisePatchInventory.ps1)

```powershell
.\Patch-Management\Get-EnterprisePatchInventory.ps1 -ComputerName 'app01.example.test' -Latest 10 |
    Select-Object ComputerName, HotFixID, InstalledOn
```

**Example result** · ComputerName=app01.example.test, HotFixID=KB5000000, InstalledOn=2026-01-14

Cross-check the result against the patch platform for broader compliance.

## Get-FolderPermissionInventory

Inspect explicit access entries on a finance share before migration. [Script](../Security/Get-FolderPermissionInventory.ps1)

```powershell
.\Security\Get-FolderPermissionInventory.ps1 -LiteralPath 'C:\Lab\Finance' -Recurse -ExplicitOnly |
    Select-Object Path, Identity, Rights, AccessType
```

**Example result** · Path=C:\Lab\Finance\Archive, Identity=LAB\Contractors, Rights=Modify, AccessType=Allow

Verify the group’s effective access using a test account and review whether the entry is expected.

## Get-TlsCipherExposure

Review the local Schannel server policy for a legacy TLS protocol. [Script](../Security/Get-TlsCipherExposure.ps1)

```powershell
.\Security\Get-TlsCipherExposure.ps1 |
    Where-Object { $_.Check -eq 'Protocol' -and $_.Name -eq 'TLS 1.0' -and $_.Role -eq 'Server' } | Select-Object Name, Role, Enabled, Review
```

**Example result** · Name=TLS 1.0, Role=Server, Enabled=1, Review=True

Compare the setting with policy and validate actual endpoint behavior separately.

## Set-IISSecurityHeaders

Preview proposed response headers before an IIS change window. [Script](../Security/Set-IISSecurityHeaders.ps1)

```powershell
.\Security\Set-IISSecurityHeaders.ps1 -SiteName 'Lab Portal' |
    Select-Object Header, Value, Action
```

**Example result** · Header=X-Content-Type-Options, Value=nosniff, Action=ProposedAdd

Review application compatibility with the site owner before requesting any change.

## Get-FileRetentionCandidates

Find archive files older than 120 days and prepare an owner review. [Script](../Storage/Get-FileRetentionCandidates.ps1)

```powershell
.\Storage\Get-FileRetentionCandidates.ps1 -LiteralPath 'C:\Lab\Archive' -OlderThanDays 120 -Recurse |
    Select-Object Path, SizeBytes, LastWriteTimeUtc
```

**Example result** · Path=C:\Lab\Archive\export.csv, SizeBytes=8192, LastWriteTimeUtc=2025-08-10 14:30

Confirm the retention rule and any applicable holds with the data owner.

## Get-LogicalDiskInventory

Identify local fixed drives approaching the team’s capacity threshold. [Script](../Storage/Get-LogicalDiskInventory.ps1)

```powershell
.\Storage\Get-LogicalDiskInventory.ps1 |
    Where-Object { $null -ne $_.PercentFree -and $_.PercentFree -lt 15 } | Select-Object Drive, PercentFree
```

**Example result** · Drive=D:, PercentFree=12.5

Check recent growth and review capacity with the service owner.

## Get-VMHostNetworkInventory

Verify a VMkernel adapter’s port group and VLAN after a host migration. [Script](../Virtualization/Get-VMHostNetworkInventory.ps1)

```powershell
.\Virtualization\Get-VMHostNetworkInventory.ps1 |
    Select-Object VMHost, Adapter, PortGroup, VlanId
```

**Example result** · VMHost=esx01.example.test, Adapter=vmk0, PortGroup=Management Network, VlanId=120

Compare the result with the approved host network design. Run from an authorized PowerCLI session already connected to vCenter.

## Get-WindowsStartupHealth

Check local boot time and identify automatic services to review after patching. [Script](../Windows/Get-WindowsStartupHealth.ps1)

```powershell
.\Windows\Get-WindowsStartupHealth.ps1 |
    Select-Object ComputerName, LastBootTime, AutomaticServicesNotRunningCount
```

**Example result** · ComputerName=APP01, LastBootTime=2026-01-15 08:15, AutomaticServicesNotRunningCount=1

Inspect the service list and account for delayed or trigger-start behavior before escalating.
