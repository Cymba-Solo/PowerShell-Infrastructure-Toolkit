# ErrorFinder v14

ErrorFinder is a Windows incident-triage tool for infrastructure engineers and support teams. It combines symptoms and incident times with Windows events, exported event logs, and application log signatures. It ranks the evidence, links to support references, and suggests the next check and its expected outcome. A case file lets you record those checks and retest after an approved change. The diagnostic scripts do not apply fixes.

[Quick start](#quick-start) · [Investigation workflow](#investigation-workflow) · [Configuration](#configuration) · [Validation](#validation)

## Requirements and files

- Windows with PowerShell 5.1 or later. Start with an account that can read the required logs. Run elevated if Security auditing or another protected channel requires it.
- Place both runtime scripts in the same directory. From the toolkit root, run `Set-Location .\Monitoring\ErrorFinder` before using the examples below.
- Internet access is optional for local diagnostics. Online source discovery and the opt-in AI integration need access to the chosen services.

| File | Purpose |
| --- | --- |
| [ErrorFinder.ps1](ErrorFinder.ps1) | Investigate a symptom, event, app failure, or recurring incident. |
| [HealthScan.ps1](HealthScan.ps1) | Check the computer more broadly and compare health snapshots. |
| [ErrorFinder.Tests.ps1](ErrorFinder.Tests.ps1), [HealthScan.Tests.ps1](HealthScan.Tests.ps1) | Exercise the diagnostic logic and health checklist with controlled inputs. |
| [ErrorFinder.MonteCarlo.py](ErrorFinder.MonteCarlo.py), [ErrorFinder.Vectors.json](ErrorFinder.Vectors.json) | Run the synthetic decision model or use the bundled regression scenarios. Python is needed only for the simulator. |

## Quick start

Start locally with a precise symptom and a narrow window. The timestamps and paths in these examples are placeholders.

```powershell
$incident = [datetime]'2026-12-15T09:20:00'
.\ErrorFinder.ps1 -Symptom 'Unexpected restart during sign-in' `
    -IncidentTime $incident -HoursBack 6 -Offline
```

1. Read **Coverage** to see which channels were read, unavailable, or limited.
2. Check the **Incident timeline** for events before and after the reported onset. A nearby timestamp alone cannot establish causation.
3. Open **Problems explained** and run the first read-only check. Compare the result with the expected evidence and inspect the cited source for version and platform applicability.
4. If a change is approved, record what changed and retest the original symptom under comparable conditions.

## Investigation workflow

```mermaid
flowchart TD
  A["Enter symptom and incident times"] --> B{"Choose evidence"}
  B --> C["Live Windows channels"]
  B --> D["Exported EVTX and application logs"]
  C --> E["Group, rank, and check coverage"]
  D --> E
  E --> F{"Online research enabled?"}
  F -->|Yes| G["Look up support references"]
  F -->|No| H["Use local evidence and bundled references"]
  G --> I["Review findings and record next check"]
  H --> I
  I --> J{"Outcome of check or retest"}
  J -->|More evidence needed| E
  J -->|Verified or deferred| K["Record outcome"]
```

### Investigate an exported event log

```powershell
.\ErrorFinder.ps1 -EvtxPath 'C:\Cases\System.evtx' `
    -IncidentTime $incident -HoursBack 48 -Offline
```

An EVTX path selects exported logs and skips live channels unless you also specify `-LogName`. Specify a window that covers the original incident and account for time-zone differences between capture and analysis. Multiple dates can be supplied with `-OtherIncidentTime`. If the primary time is omitted, the most recent supplied occurrence becomes the anchor. Earlier occurrences can extend the lookback.

### Correlate a text application log

```powershell
.\ErrorFinder.ps1 -Symptom 'Application disconnects after login' `
    -ApplicationName 'Example Client' -ApplicationVersion '2.4.1' `
    -ApplicationLogPath 'C:\Cases\client.log' -ApplicationLogUtc -Offline
```

Use `-ApplicationLogUtc` when the log timestamps are UTC. ErrorFinder scans the tail of each selected file and groups recognized signatures. Check the tail limit and timestamps if expected entries are missing. For online research, remove `-Offline` and optionally supply one or more relevant public GitHub repositories as `-ApplicationRepository 'owner/repo'`.

### Compare with a previous run

```powershell
.\ErrorFinder.ps1 -Offline -JsonPath 'C:\Cases\before.json'
.\ErrorFinder.ps1 -Offline -BaselinePath 'C:\Cases\before.json' `
    -JsonPath 'C:\Cases\after.json'
```

Use comparable channels, event limits, time windows, and app inputs. Review new, recurring, and no-longer-seen signatures in context. A signature can disappear because coverage changed or its prior event aged out.

### Record a check and retest

```powershell
$case = 'C:\Cases\restart-case.json'
.\ErrorFinder.ps1 -Symptom 'Unexpected restart during sign-in' -Offline -CasePath $case

# Substitute the exact pending check ID shown in the report.
.\ErrorFinder.ps1 -Offline -CasePath $case -CheckId '<reported check ID>' `
    -Result Observed -Observation 'The check returned the expected evidence.'
```

Use `Observed`, `Absent`, or `Inconclusive` for evidence checks and `RetestPassed` or `RetestFailed` for retests. Record actual observations, including ambiguity. The workflow can ask for confirmation before ruling out a cause, request a tie-break on conflicting observations, or defer a case when evidence stays inconclusive. It defaults to two successful retests. Supply `-SymptomEveryHours` for intermittent failures to require an observation period based on recurrence.

### Run a broader health scan

```powershell
.\HealthScan.ps1 -Offline -OutputFolder 'C:\Cases'
# Inspect selected checklist areas without saving a report.
.\HealthScan.ps1 -Area 1,2,3 -Offline -AsObject
```

HealthScan has 33 checklist areas and reports role-specific checks with statuses such as **Healthy**, **Warning**, **Critical**, **Unknown**, **Not applicable**, **Not tested**, and **Collection failed**. Review coverage before treating the report as a health assessment. Use a prior HealthScan JSON file with `-BaselinePath`. For an authorized TCP reachability check, pass `-Endpoint 'host:port'` during a network-enabled run.

## Sources and AI research

| Source | How ErrorFinder uses it |
| --- | --- |
| Microsoft Learn | Looks up candidate material using provider, event ID, or recognized error codes. |
| Vendor support | Includes curated references for products such as VMware/Broadcom, Citrix, NetScaler, Veeam, Cisco Secure Client, Dell PowerEdge, HPE ProLiant, and Sysinternals. |
| GitHub application issue trackers | Queries eligible application signatures in relevant or explicitly configured public repositories. Check product/version alignment and issue status before using a suggested workaround. |
| Optional chat completion endpoint | Receives a bounded evidence summary and proposes evidence-linked diagnostic guidance. |

Without `-Offline`, public source queries may disclose provider names, event IDs, recognized codes, and issue-search terms. Use `-Offline` for cases that must stay local.

```powershell
# Set the API key through your approved secret-handling process first.
.\ErrorFinder.ps1 -Symptom 'Windows service fails to start' `
    -DeepResearch -ChatModel '<model-id>' -ChatApiKeyVariable 'OPENAI_API_KEY'
```

`-DeepResearch` requires a model and defaults to the OpenAI chat completions endpoint. Use `-ChatEndpoint` for a compatible endpoint ending in `/chat/completions`. Remote endpoints require HTTPS and a key. Loopback HTTP can run without a key. `-Offline` and `-DeepResearch` are mutually exclusive.

The chat request includes selected event metadata, relative timing, recognized signatures, coverage, source links, and prior check outcomes. It ranks a bounded set of findings and validates the response against evidence IDs and the collected source URLs. Validated guidance still needs operator review. Confirm the provider and its data handling before enabling this mode.

## Configuration

| Task | Options |
| --- | --- |
| Scope collection | `-HoursBack` (24 by default), `-LogName` (supports patterns), `-EvtxPath`, `-EventId`, `-IncludeWarnings`, `-IncludeAuditFailures`. |
| Correlate occurrences | `-Symptom`, `-PromptForSymptom`, `-IncidentTime`, up to ten `-OtherIncidentTime` values, `-TimelineMinutes` (30 by default). |
| Bound effort | `-MaxEventsPerLog` (500), `-Top` (15), `-MaxLookups` (15), `-SourcesPerFinding` (3), `-MaxApplicationLookups` (5), `-ApplicationTailLines` (5,000). |
| Control data exposure | `-Offline`, `-NoEventDetail`, `-SkipHealthChecks`. `-ShowPersonalData` relaxes display redaction. Leave it off for routine use. |
| Persist or integrate | `-ReportPath`, `-NoReportFile`, `-JsonPath`, `-AsObject`, `-BaselinePath`, `-CasePath`. |
| View built-in help | `Get-Help .\ErrorFinder.ps1 -Full` and `Get-Help .\HealthScan.ps1 -Full`. |

## Outputs and data handling

Default ErrorFinder filenames start with `ErrorFinder-Report-` and `ErrorFinder-ForChatbot-`. The script tries its own folder, the working directory, and then the system temp directory.

| Output | When it is written |
| --- | --- |
| ErrorFinder HTML and chatbot brief | Default console run. With `-ReportPath`, writes the requested HTML and skips the default brief. |
| Diagnostic object | `-AsObject` sends a structured report to the PowerShell pipeline and suppresses default files. |
| JSON snapshot and case history | Written when `-JsonPath` or `-CasePath` is supplied, respectively. Specify a fresh JSON export filename for each run. |
| HealthScan HTML and JSON | Default HealthScan run. `-OutputFolder` changes the location. `-AsObject` saves neither file. |

`-NoReportFile` suppresses default report files. Explicit output paths still request writes. Treat logs, console output, reports, chatbot briefs, and case files as sensitive even with default redaction. Inspect them for host names, paths, identifiers, or credentials before sharing. Save incident artifacts outside the Git checkout.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| Protected log unavailable | Confirm the channel exists and is enabled. Use an authorized elevated session or inspect a trusted export. |
| Empty findings or missing app events | Check the incident time, time zone, retention, log names, severity filters, tail limits, and configured event caps. |
| A finding lacks an online source | Review lookup status and query limits. Check connectivity and search the relevant vendor knowledge base for the exact version and error. |
| Chat request or response validation failed | Check endpoint compatibility, configured model, credentials, network policy, and the reported validation outcome. Continue with the local report and linked sources. |
| Health areas show Unknown or Not tested | Check role detection, prerequisites, permissions, and whether the run was offline. |

## Validation

Run these from the ErrorFinder directory:

```powershell
.\ErrorFinder.Tests.ps1
.\HealthScan.Tests.ps1
python .\ErrorFinder.MonteCarlo.py 2000
```

The Python harness was rerun with 2,000 trials per primary condition using its bundled assumptions, with no added difficulty multiplier. Across four fresh seeded runs, the tuned model reported **86.0–87.4% correct decisions**, **0.57–0.98% wrong among closed cases**, and **11.8–13.2% left open**. With all assumptions set to their least favorable third, it reported **58.8% correct decisions** and **10.10% wrong among closed cases**. These are model outcomes. Live Windows collection, vendor retrieval, and chat endpoint behavior require separate integration validation. For a Windows lab run, record the OS and PowerShell versions, selected channels, expected event IDs, observed coverage, lookup results, and whether the original symptom recurs after an approved change.
