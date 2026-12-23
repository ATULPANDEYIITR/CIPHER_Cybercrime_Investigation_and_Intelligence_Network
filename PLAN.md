# CIPHER implementation plan

## Product scope

CIPHER is a case and evidence-custody metadata service for cybercrime investigation workflows. The starter repository did not define detailed requirements, so the implementation is intentionally limited to case records, evidence metadata, local SHA-256 hashing, and custody-transfer records. Evidence binaries are never uploaded or stored.

## Definition of done

- [x] Establish repository access and preserve the original default-branch state.
- [x] Implement case creation, listing, retrieval, pagination, and controlled updates.
- [x] Register evidence metadata against a case, including SHA-256 digest and byte count.
- [x] Provide a streaming local-file SHA-256 utility.
- [x] Record initial collection and sequential custodian transfers as append-only events.
- [x] Link custody events with HMAC-SHA-256 and verify the chain before transfers and on reads.
- [x] Bind all immutable evidence metadata to the custody HMAC chain and reject post-registration metadata changes.
- [x] Add a transactional v1-to-v2 migration that verifies legacy custody history and collection metadata before applying the new fingerprints.
- [x] Require two distinct, sufficiently long secrets and fail closed when configuration is invalid.
- [x] Add strict input validation, duplicate checks, bounded pagination, and parameterized persistence operations.
- [x] Add automated API, persistence, authentication, validation, integrity, and hashing tests.
- [x] Add CI configuration for linting, formatting, and tests.
- [x] Add a conservative Docker/Compose deployment profile and environment example.
- [x] Document setup, configuration, API usage, architecture, deployment, security limits, and troubleshooting.
- [x] Add a changelog and maintain progress notes.
- [ ] Perform a fresh clone and README-only verification. Blocked because this runtime cannot resolve `github.com` for Git cloning.
- [x] Confirm hosted CI passes for schema v2 and the 0.3.0 documentation/version update. Runs 51232442986 and 51232805966 passed formatting, lint, and all 26 tests on Python 3.12, 3.13, and 3.14.
- [ ] Create the requested backup/release tags. The connected GitHub interface used here has no tag-creation operation; the original commit is preserved on `backup-before-agent` as a branch instead.
- [ ] Perform a real deployment. No target host, DNS, or deployment credentials were provided/configured.

## Milestones

### M1 - Preserve and inspect

- Verify repository metadata and push permission.
- Preserve the initial commit on a backup ref.
- Inspect code, tests, configuration, history, issues, pull requests, and workflows.

### M2 - Core service

- Implement the bounded case and evidence metadata API.
- Add append-only, HMAC-linked custody events.
- Add input validation and fail-closed bearer authentication.

### M3 - Quality and operations

- Add automated tests, lint/format configuration, and CI.
- Add non-root container deployment configuration.
- Document intended operation, limitations, and security assumptions.

### M4 - Final verification

- Re-run tests and static checks.
- Verify the remote branch and hosted workflow result.
- Complete clone, release tagging, and deployment only where the current environment provides the required capability and access.

## Security gates before real evidence use

This is an operational metadata prototype, not a certified forensic system. Before handling real investigations, an organization must provide approved identity and authorization controls, independently verified operator identities, external immutable audit retention, managed key lifecycle, encrypted storage and backups, TLS termination, privacy/legal review, and independent security testing.
