# PowerShell Enterprise Infrastructure Toolkit

Standalone administrative utilities for authorized Windows, SQL Server, VMware, DNS, Active Directory, IIS and web-service environments.

## Featured tool

[ErrorFinder v14](Monitoring/ErrorFinder/README.md) correlates Windows events, application logs, and user symptoms to guide incident triage. Its companion HealthScan script provides a broader Windows health assessment. The guide includes an incident workflow diagram, offline and AI-assisted examples, and reproducible simulation results.

## Start here

Run from the repository root against an authorized lab environment. The output below uses **fictional lab data** to illustrate selected fields. It does not represent a live integration test.

### 1. Active Directory migration readiness

Collect forest, domain, controller, trust, and replication evidence before planning a migration. Requires the ActiveDirectory module and directory read access.

```powershell
.\Active-Directory\Get-ADMigrationReadiness.ps1 -DomainController 'dc01.example.test' |
    Select-Object Check, Status, @{Name='Items'; Expression={$_.Data.Count}}
```

```text
Check                Status     Items
-----                ------     -----
Forest               Collected      1
Controllers          Collected      2
ReplicationFailures  Collected      0
```

**Validation** · Windows AD integration pending. A collection result of **Collected** means the query completed. Migration approval requires separate review.

### 2. DNS infrastructure audit

Review IPv4 addresses shared across host records and identify mixed aging states. Requires the DnsServer module and access to the selected zones.

```powershell
.\DNS\Get-DNSInfrastructureAudit.ps1 -ComputerName 'dns01.example.test' -ZoneName 'example.test' |
    Select-Object Address, Count, ReviewSharedAddress, ReviewMixedAging
```

```text
Address        Count ReviewSharedAddress ReviewMixedAging
-------        ----- ------------------- ----------------
192.0.2.25         2                True             True
```

**Validation** · Live Windows DNS testing pending. A shared address can be intentional.

### 3. Folder permission inventory

Review explicit access control entries before migrating a file share. Requires access to read the target folders' Windows ACLs.

```powershell
.\Security\Get-FolderPermissionInventory.ps1 -LiteralPath 'C:\Example\Finance' -Recurse -ExplicitOnly |
    Select-Object Path, Identity, Rights, AccessType
```

```text
Path                Identity         Rights         AccessType
----                --------         ------         ----------
C:\Example\Finance  EXAMPLE\FinRead  ReadAndExecute Allow
```

**Validation** · PowerShell 7.4.19 parser and mocked ACL and traversal checks passed. Live Windows ACL testing pending. Output describes configured entries. Effective access also depends on group membership, share permissions, and access evaluation.

## Choose a starting point

```mermaid
flowchart TD
 A{"What are you reviewing?"}
 A -->|Domain migration| B["AD migration readiness"]
 A -->|DNS cutover| C["DNS infrastructure audit"]
 A -->|File share migration| D["Folder permission inventory"]
 A -->|Routine operations| E["Administration scenarios"]
```

[Go to the three quick-start examples](#start-here) or [browse the administration scenarios](docs/administration-scenarios.md).

## Silver Wins — SharePoint migration inventory (engineering preview)

Curated, AI-assisted modernizations of MIT-licensed scripts by Bart Kuppens (2016). Original attribution and [upstream license](SharePoint/LICENSE.upstream.md) are retained.

| Tool | Purpose |
|---|---|
| [Get-SPWebTemplateInventory.ps1](SharePoint/Get-SPWebTemplateInventory.ps1) | Count web templates within an explicitly selected site collection before migration. |
| [Get-SPEventReceiverInventory.ps1](SharePoint/Get-SPEventReceiverInventory.ps1) | Inventory list event receivers and optionally filter by exact assembly identity. |

Both scripts are read-only, return structured objects, require an explicit site collection URL, stop on errors and dispose SharePoint objects in finally blocks. Intended for authorized on-premises SharePoint farms using Windows PowerShell 5.1; not SharePoint Online. Static review only: parser and live farm tests are pending. Review and test in a lab before use. Reports may contain sensitive infrastructure metadata.

```powershell
.\SharePoint\Get-SPWebTemplateInventory.ps1 -SiteUrl 'https://sharepoint.example.test/sites/demo'
.\SharePoint\Get-SPEventReceiverInventory.ps1 -SiteUrl 'https://sharepoint.example.test/sites/demo'
```

## Script catalog

| Area | Tools |
|---|---|
| Active Directory | [Get-ADMigrationReadiness.ps1](Active-Directory/Get-ADMigrationReadiness.ps1)<br>[Get-EmptyADGroup.ps1](Active-Directory/Get-EmptyADGroup.ps1) |
| DNS | [Get-DcDnsDiagnostic.ps1](DNS/Get-DcDnsDiagnostic.ps1)<br>[Get-DNSInfrastructureAudit.ps1](DNS/Get-DNSInfrastructureAudit.ps1) |
| Database | [Get-SqlCpuInventory.ps1](Database/Get-SqlCpuInventory.ps1) |
| Messaging | [Get-ExchangeInfrastructureHealth.ps1](Messaging/Get-ExchangeInfrastructureHealth.ps1) |
| Monitoring | [ErrorFinder and HealthScan](Monitoring/ErrorFinder/README.md)<br>[Get-WindowsEventLogSummary.ps1](Monitoring/Get-WindowsEventLogSummary.ps1) · [Scenario](docs/administration-scenarios.md#get-windowseventlogsummary)<br>[Get-WindowsServerHealth.ps1](Monitoring/Get-WindowsServerHealth.ps1)<br>[Test-WebServiceHealth.ps1](Monitoring/Test-WebServiceHealth.ps1) |
| Patch management | [Get-EnterprisePatchInventory.ps1](Patch-Management/Get-EnterprisePatchInventory.ps1) |
| Security and IIS | [Get-FolderPermissionInventory.ps1](Security/Get-FolderPermissionInventory.ps1) · [Scenario](docs/administration-scenarios.md#get-folderpermissioninventory)<br>[Get-TlsCipherExposure.ps1](Security/Get-TlsCipherExposure.ps1)<br>[Set-IISSecurityHeaders.ps1](Security/Set-IISSecurityHeaders.ps1) |
| SharePoint | [Web template inventory](SharePoint/Get-SPWebTemplateInventory.ps1)<br>[Event receiver inventory](SharePoint/Get-SPEventReceiverInventory.ps1) |
| Storage | [Get-FileRetentionCandidates.ps1](Storage/Get-FileRetentionCandidates.ps1) · [Scenario](docs/administration-scenarios.md#get-fileretentioncandidates)<br>[Get-LogicalDiskInventory.ps1](Storage/Get-LogicalDiskInventory.ps1) · [Scenario](docs/administration-scenarios.md#get-logicaldiskinventory) |
| Virtualization | [Get-VMHostNetworkInventory.ps1](Virtualization/Get-VMHostNetworkInventory.ps1)<br>[vCheck upstream reference](Virtualization/vCheck/README.md) |
| Windows | [Get-WindowsStartupHealth.ps1](Windows/Get-WindowsStartupHealth.ps1) · [Scenario](docs/administration-scenarios.md#get-windowsstartuphealth) |

Open a script and choose **Download raw file**, or use **Code → Download ZIP** to download the toolkit.

## Checked PowerShell scenarios

The [administration scenario guide](docs/administration-scenarios.md) shows when to run each of the five parser-checked utilities, which fields to inspect, and how to act on the sample result.

## Additional read-only examples

| Script | Use |
|---|---|
| [Get-FolderPermissionInventory.ps1](Security/Get-FolderPermissionInventory.ps1) | Audit directory access control entries. Supports recursion and explicit entries only. |
| [Get-FileRetentionCandidates.ps1](Storage/Get-FileRetentionCandidates.ps1) | Identify files older than a retention cutoff without deleting them. |
| [Get-LogicalDiskInventory.ps1](Storage/Get-LogicalDiskInventory.ps1) | Inventory fixed logical disks, capacity, and percentage free. |
| [Get-WindowsEventLogSummary.ps1](Monitoring/Get-WindowsEventLogSummary.ps1) | Query a bounded time window and return event metadata with optional event IDs. |
| [Get-WindowsStartupHealth.ps1](Windows/Get-WindowsStartupHealth.ps1) | Check last boot time and flag automatic services that are currently stopped for review. |

```powershell
.\Security\Get-FolderPermissionInventory.ps1 -LiteralPath 'C:\Example' -Recurse -ExplicitOnly
.\Storage\Get-FileRetentionCandidates.ps1 -LiteralPath 'C:\Example' -OlderThanDays 120 -Recurse
.\Storage\Get-LogicalDiskInventory.ps1
.\Monitoring\Get-WindowsEventLogSummary.ps1 -LogName System -EventId 41,6008
.\Windows\Get-WindowsStartupHealth.ps1
```

The CIM scripts accept caller-owned `-CimSession` objects. Remote event collection requires access to the target Windows event log. Both filesystem scripts skip reparse points. The permissions report lists configured entries, with effective access subject to additional Windows and share policies.

All five scripts passed PowerShell 7.4.19 parsing and local fixture or mock checks. Windows PowerShell 5.1 is the intended baseline. Live Windows, remote CIM and Windows event-log integration still require validation. These are independent AI-assisted implementations of administrative tasks identified in supplied examples.

## Usage examples

Run from the repository root in an appropriate Windows PowerShell environment after reviewing each script and its prerequisites.

```powershell
.\Database\Get-SqlCpuInventory.ps1 -SqlInstance 'sql.example.test'
.\Virtualization\Get-VMHostNetworkInventory.ps1
.\Active-Directory\Get-EmptyADGroup.ps1
.\DNS\Get-DcDnsDiagnostic.ps1 -DomainController 'dc.example.test'
.\DNS\Get-DNSInfrastructureAudit.ps1 -ComputerName 'dns.example.test' -ZoneName 'example.test' -HtmlPath '.\dns-report.html'
.\Security\Set-IISSecurityHeaders.ps1 -SiteName 'Example Site'
.\Patch-Management\Get-EnterprisePatchInventory.ps1 -ComputerName 'server.example.test'
.\Monitoring\Test-WebServiceHealth.ps1 -Uri 'https://example.com/'
```

## Prerequisites and safeguards

Windows PowerShell 5.1 is the intended baseline, with applicable RSAT, DnsServer, ActiveDirectory, WebAdministration, VMware PowerCLI and SQL/CIM connectivity. Compatibility has not been independently tested. Use least privilege and only authorized targets. IIS changes require explicit -Apply and ShouldProcess approval; preview and review backups first. Some nondefault DCDiag DNS modes may create temporary records. DNS shared addresses may be intentional. Empty AD groups are review candidates, not deletion recommendations. QFE inventory is not complete patch compliance. HEAD requests can differ from GET behavior. Reports may expose sensitive infrastructure data; do not publish collected output.

## Provenance and validation

Independent engineering portfolio curated by J. C. Glover. These are AI-assisted adaptations of supplied administrative scripts; exclusive original authorship and redistribution rights have not been established. Original third-party health scripts are excluded. Except for the explicitly MIT-licensed SharePoint adaptations, no license is granted pending rights review. Public download availability is not a grant of redistribution rights.

The original download collection did not receive live execution or PowerShell parser validation during its initial review. Treat scripts as engineering examples requiring review and testing in a nonproduction environment before use. This collection is independent of the proprietary Silver Wins runtime.
