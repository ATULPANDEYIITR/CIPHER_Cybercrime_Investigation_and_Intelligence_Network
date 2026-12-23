# Changelog

All notable project changes are recorded here.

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
