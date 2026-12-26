# Changelog

All notable project changes are recorded here.

## 0.6.0 - 2026-12-26

### Added

- PostgreSQL persistence for investigation cases, evidence metadata, custody events, named users, sessions, login throttling, and application audit events.
- PostgreSQL schema bootstrap and version tracking through \`cipher_schema_migrations\`.
- Transaction-scoped advisory locks to serialize HMAC audit sequence appends across concurrent application workers.
- PostgreSQL append-only triggers for evidence metadata, custody history, and application audit events.
- Optional \`CIPHER_DATABASE_URL\` DSN, retaining the existing SQLite \`CIPHER_DATABASE_PATH\` backend.
- PostgreSQL Docker Compose overlay and an isolated-schema PostgreSQL integration test in CI.

### Changed

- Database health checks and query helpers now support either backend.
- Unique-constraint handling is driver-independent.
- Package and API version advanced to 0.6.0.

### Operational notes

- Setting a PostgreSQL DSN initializes a PostgreSQL schema; it does not automatically copy existing SQLite records.
- PostgreSQL does not replace external immutable audit retention, institutional identity proofing, MFA/SSO, or forensic/legal validation.


## 0.5.0 - 2026-12-26

### Added

- Identity mode with investigator accounts, scrypt password hashing, opaque expiring sessions, and hashed session-token storage.
- Role-based API permissions for ADMIN, INVESTIGATOR, REVIEWER, and AUDITOR.
- Local interactive \`cipher-admin create-user\` provisioning command for the first administrator and subsequent accounts.
- User administration APIs, last-active-administrator protection, session revocation on account disable/password reset, and database-backed login throttling.
- Append-only HMAC-linked application audit events for account lifecycle and case/evidence/custody mutations, verified before reads and before extending the chain.
- Responsive same-origin web console for sign-in, case search and creation, evidence registration, custody-chain viewing and transfers, user administration, and audit verification.
- Restrictive content security policy and packaging rules for shipping web assets within the Python distribution.
- Schema v3 migration for users, sessions, audit events, and login-failure records.

### Changed

- Docker Compose defaults to identity authentication while preserving the legacy shared-token mode for compatibility.
- Package and API version advanced to 0.5.0.
- Setup and deployment documentation now covers identity provisioning, roles, session lifetime, and browser-console use.

### Security notes

- Legacy shared-token mode maps the service token to ADMIN and is intended for compatibility, not multi-user production access.
- The application audit chain is tamper-evident against ordinary application-level writes but remains in the same SQLite database; privileged database administrators can bypass SQLite triggers.
- The web console stores its short-lived bearer token in per-tab sessionStorage. Use HTTPS and a trusted reverse proxy, and do not embed third-party scripts.
- CIPHER remains a metadata and custody-record application, not a certified forensic system or evidence-file repository.

## 0.4.0 - 2026-12-26

### Added

- Case discovery filters for status, priority, and bounded free-text search across case reference and descriptive fields.
- Evidence discovery filters for reference, SHA-256 digest, and bounded free-text search across evidence metadata.
- Parameterized SQL query helpers with literal wildcard escaping, stable pagination, and additive SQLite indexes for common exact filters.
- API regression tests for combined filters, wildcard escaping, invalid filters, and missing cases.

### Changed

- Case and evidence list response shapes remain unchanged; all discovery filters are optional and backward-compatible.
- Application and package version advanced to 0.4.0.

## 0.3.0 - 2026-12-23

### Added

- Evidence metadata fingerprints are included in HMAC-signed custody events and verified on reads and before transfers.
- Evidence metadata rows are append-only in SQLite, in addition to the custody event log.
- Automatic schema v1-to-v2 migration verifies legacy event signatures, the collection event, and metadata consistency before upgrading.
- Migration tests cover valid multi-event custody histories, corrupted legacy event histories, missing audit keys, and collection-metadata mismatches.

### Changed

- Custody transfer and custody-chain responses include the evidence-record fingerprint.
- The v1-to-v2 migration re-links and re-signs valid legacy events with the evidence fingerprint.

### Security notes

- Invalid legacy custody history is not repaired or silently re-signed during migration.
- Since v1 event signatures did not cover evidence metadata, migration can only bind the metadata values present at upgrade time; it cannot establish their historical integrity before migration.

## 0.2.0 - 2026-12-23

### Added

- Case registry API with listing, retrieval, pagination, and controlled status/priority updates.
- Evidence metadata registration linked to cases, including SHA-256 digest and file size.
- Streaming \`cipher-hash\` command for local evidence files.
- Initial collection and custodian-transfer events with append-only SQLite enforcement.
- HMAC-SHA-256 custody event chain and integrity verification.
- Bearer-token API authentication with fail-closed secret configuration.
- Validation, persistence, API, integrity, and hashing tests.
- GitHub Actions quality workflow, Dependabot updates, and hardened Docker Compose configuration.
- Project plan, progress log, environment example, security policy, and operational documentation.

### Changed

- Replaced the initialization-only script with a local API entry point.
- Replaced the placeholder test and empty dependency file with a working Python package and test setup.
