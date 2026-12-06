# Toolkit admission and modernization policy

Every new or existing script must pass a modernization review before publication or re-release. Prefer useful enterprise diagnostics, resilience, capacity, compliance, and operational automation over trivial examples.

- Identify original third-party author and upstream revision; retain copyright and license notices. Verify permission to redistribute modifications. If unknown, hold source publication or link to a verified upstream resource; do not invent attribution.
- Remove employer-specific hostnames, accounts, paths, credentials, and operational data. Do not publish secrets or confidential code, including through Git history.
- Replace deprecated interfaces where supported, document minimum PowerShell/module/platform versions, use explicit targets, structured output and per-target failure reporting.
- Prefer read-only defaults and least privilege. Mutations require explicit opt-in, ShouldProcess, and documented recovery procedures.
- Validate syntax, unit tests and representative integration behavior. Record actual test results and limitations; do not imply production readiness without evidence.
- Preserve upstream provenance and distinguish toolkit adaptations from third-party authorship.
- Retrospectively review existing scripts under the same rules. Existing adapted scripts with unidentified original authors require provenance review before claiming third-party qualification.

## Current intake

vCheck: curated upstream reference; prefer a reviewed newer upstream revision over historical v5. HBA inventory, capacity analysis, RDP inventory and software inventory: modernization candidates, original author and redistribution rights unverified. Employer-associated scripts and internal administrative commands are excluded until explicitly cleared. Legacy ONTAP powerpack requires provenance and compatibility review.
