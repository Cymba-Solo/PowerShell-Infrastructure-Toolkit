# PowerShell Enterprise Infrastructure Toolkit

Eight standalone administrative utilities for authorized Windows, SQL Server, VMware, DNS, Active Directory, IIS and web-service environments.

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

No live execution or PowerShell parser validation was performed. Treat scripts as engineering examples requiring review and testing in a nonproduction environment before use. This collection is independent of the proprietary Silver Wins runtime.
