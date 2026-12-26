# Changelog

All notable project changes are recorded here.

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
- Streaming `cipher-hash` command for local evidence files.
- Initial collection and custodian-transfer events with append-only SQLite enforcement.
- HMAC-SHA-256 custody event chain and integrity verification.
- Bearer-token API authentication with fail-closed secret configuration.
- Validation, persistence, API, integrity, and hashing tests.
- GitHub Actions quality workflow, Dependabot updates, and hardened Docker Compose configuration.
- Project plan, progress log, environment example, security policy, and operational documentation.

### Changed

- Replaced the initialization-only script with a local API entry point.
- Replaced the placeholder test and empty dependency file with a working Python package and test setup.
