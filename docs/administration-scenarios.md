# PowerShell administration scenarios

Run these commands from the repository root with the prerequisites in the [toolkit README](../README.md#prerequisites-and-safeguards). Substitute authorized lab targets for the example hostnames, sites, and paths. The sample results use representative values to show what to inspect. They are separate from the toolkit's recorded validation status. Commands select the fields relevant to each task.

All five scripts passed parsing in PowerShell 7.4.19. File retention was exercised against local filesystem fixtures. Folder permissions used a mocked Windows ACL provider with filesystem traversal fixtures. Disk inventory, event collection, and startup health used mocked Windows providers. Live Windows integration is pending.

## Get-WindowsEventLogSummary

Collect restart-related event metadata after an unexpected Windows outage. [Script](../Monitoring/Get-WindowsEventLogSummary.ps1)


```mermaid
flowchart TD
 A["Query system log by time and event ID"] --> B{"Matching events?"}
 B -->|Yes| C["Correlate event timestamps"]
 B -->|No| D["Review the time window"]
 A -.->|Query fails| E["Check access and connectivity"]
```

```powershell
.\Monitoring\Get-WindowsEventLogSummary.ps1 -LogName System -EventId 41,6008 -Since (Get-Date).AddDays(-7) |
    Select-Object Id, ProviderName, TimeCreated
```

**Example result** · Id=41, ProviderName=Microsoft-Windows-Kernel-Power, TimeCreated=2026-01-15 09:42

Correlate the timestamp with maintenance records and neighboring events to investigate the cause.

## Get-FolderPermissionInventory

Inspect explicit access entries on a finance share before migration. [Script](../Security/Get-FolderPermissionInventory.ps1)


```mermaid
flowchart TD
 A["Collect explicit folder ACL entries"] --> B{"Unexpected access entry?"}
 B -->|Yes| C["Verify effective access"]
 C --> D["Review with folder owner"]
 B -->|No| E["Record the ACL baseline"]
```

```powershell
.\Security\Get-FolderPermissionInventory.ps1 -LiteralPath 'C:\Lab\Finance' -Recurse -ExplicitOnly |
    Select-Object Path, Identity, Rights, AccessType
```

**Example result** · Path=C:\Lab\Finance\Archive, Identity=LAB\Contractors, Rights=Modify, AccessType=Allow

Verify the group’s effective access using a test account and review whether the entry is expected.

## Get-FileRetentionCandidates

Find archive files older than 120 days and prepare an owner review. [Script](../Storage/Get-FileRetentionCandidates.ps1)


```mermaid
flowchart TD
 A["Compare last write times to cutoff"] --> B{"Files past cutoff?"}
 B -->|Yes| C["Review retention and holds"]
 C --> D["Confirm disposition with owner"]
 B -->|No| E["Record the review result"]
```

```powershell
.\Storage\Get-FileRetentionCandidates.ps1 -LiteralPath 'C:\Lab\Archive' -OlderThanDays 120 -Recurse |
    Select-Object Path, SizeBytes, LastWriteTimeUtc
```

**Example result** · Path=C:\Lab\Archive\export.csv, SizeBytes=8192, LastWriteTimeUtc=2025-08-10 14:30

Confirm the retention rule and any applicable holds with the data owner.

## Get-LogicalDiskInventory

Identify local fixed drives approaching the team’s capacity threshold. [Script](../Storage/Get-LogicalDiskInventory.ps1)


```mermaid
flowchart TD
 A["Collect capacity and free space"] --> B{"Below review threshold?"}
 B -->|Yes| C["Check growth and usage"]
 C --> D["Review capacity with owner"]
 B -->|No| E["Record free space"]
```

```powershell
.\Storage\Get-LogicalDiskInventory.ps1 |
    Where-Object { $null -ne $_.PercentFree -and $_.PercentFree -lt 15 } | Select-Object Drive, PercentFree
```

**Example result** · Drive=D:, PercentFree=12.5

Check recent growth and review capacity with the service owner.

## Get-WindowsStartupHealth

Check local boot time and identify automatic services to review after patching. [Script](../Windows/Get-WindowsStartupHealth.ps1)


```mermaid
flowchart TD
 A["Collect boot time and service state"] --> B{"Automatic service stopped?"}
 B -->|Yes| C["Check trigger or delayed startup"]
 C --> D["Investigate unexpected stops"]
 B -->|No| E["Record startup check"]
```

```powershell
.\Windows\Get-WindowsStartupHealth.ps1 |
    Select-Object ComputerName, LastBootTime, AutomaticServicesNotRunningCount
```

**Example result** · ComputerName=APP01, LastBootTime=2026-01-15 08:15, AutomaticServicesNotRunningCount=1

Inspect the service list and account for delayed or trigger-start behavior before escalating.
