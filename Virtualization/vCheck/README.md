# vCheck for vSphere — curated third-party resource

**Original author:** Alan Renouf and community contributors.

**Upstream:** https://github.com/alanrenouf/vCheck-vSphere

## Operational value

Exception-oriented vSphere health reporting for daily operations, including snapshots, datastore capacity, configuration and resource issues. The plugin architecture allows operators to select checks relevant to their estate.

## Modernization decision

The supplied historical vCheck 5 script is not redistributed here. Use the newer upstream plugin-based implementation instead of the old monolithic script. Review the upstream license, release history, compatibility and plugins before adoption. No claim is made that the upstream code supports every current vSphere or PowerCLI release.

## Deployment and validation

1. Obtain the code from the upstream repository and pin a reviewed revision.
2. Verify its license and dependencies; use an isolated test environment and an approved PowerCLI version.
3. Review each enabled plugin for permissions, side effects and compatibility. Use a least-privilege read-only vCenter account where supported.
4. Validate snapshot, datastore and capacity findings against vCenter before scheduling.
5. Keep credentials and generated reports out of Git. Do not disable certificate validation to bypass trust errors.

## Attribution and status

This toolkit entry is a curated reference, not a claim of authorship of vCheck. The upstream authors retain their rights. No third-party script is copied here. Runtime compatibility has not been independently tested.
