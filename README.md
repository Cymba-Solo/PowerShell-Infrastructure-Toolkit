# PowerShell Enterprise Infrastructure Toolkit

Standalone administrative utilities for authorized Windows, SQL Server, VMware, DNS, Active Directory, IIS and web-service environments.

## Read-only Windows administration scripts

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

## Download individual scripts

| Utility | Download |
|---|---|
| [Get-SqlCpuInventory.ps1](Database/Get-SqlCpuInventory.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/Database/Get-SqlCpuInventory.ps1) |
| [Get-VMHostNetworkInventory.ps1](Virtualization/Get-VMHostNetworkInventory.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/Virtualization/Get-VMHostNetworkInventory.ps1) |
| [Get-EmptyADGroup.ps1](Active-Directory/Get-EmptyADGroup.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/Active-Directory/Get-EmptyADGroup.ps1) |
| [Get-DcDnsDiagnostic.ps1](DNS/Get-DcDnsDiagnostic.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/DNS/Get-DcDnsDiagnostic.ps1) |
| [Get-DNSInfrastructureAudit.ps1](DNS/Get-DNSInfrastructureAudit.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/DNS/Get-DNSInfrastructureAudit.ps1) |
| [Set-IISSecurityHeaders.ps1](Security/Set-IISSecurityHeaders.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/Security/Set-IISSecurityHeaders.ps1) |
| [Get-EnterprisePatchInventory.ps1](Patch-Management/Get-EnterprisePatchInventory.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/Patch-Management/Get-EnterprisePatchInventory.ps1) |
| [Test-WebServiceHealth.ps1](Monitoring/Test-WebServiceHealth.ps1) | [Raw script](https://raw.githubusercontent.com/Cymba-Solo/PowerShell-Infrastructure-Toolkit/main/Monitoring/Test-WebServiceHealth.ps1) |

Use the GitHub file page's Download raw file option, or save the raw script link. Download the entire collection using Code > Download ZIP.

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

Independent engineering portfolio curated by J. C. Glover. These are AI-assisted adaptations of supplied administrative scripts; exclusive original authorship and redistribution rights have not been established. Original third-party health scripts are excluded. No license is granted pending rights review. Public download availability is not a grant of redistribution rights.

The original download collection did not receive live execution or PowerShell parser validation during its initial review. Treat scripts as engineering examples requiring review and testing in a nonproduction environment before use. This collection is independent of the proprietary Silver Wins runtime.
