# Security policy

## Scope

CIPHER handles sensitive case and evidence-custody metadata. Do not submit real investigation data, credentials, personal data, or evidence files to public issues.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature for this repository when it is enabled. If private reporting is unavailable, contact the repository owner through a private channel before publishing technical details. Include the affected version or commit, impact, reproduction steps, and any suggested mitigation. Do not attach live evidence or production secrets.

## Operational security

- Keep API and HMAC keys out of source control and rotate them through a controlled process.
- Restrict service access to trusted networks and terminate TLS at an approved reverse proxy.
- Encrypt database storage and backups, and test restore procedures.
- Preserve an independent audit copy; a local database administrator can bypass application-level controls.
- Before a v1-to-v2 migration, back up the database and retain its original CIPHER_AUDIT_HMAC_KEY. The migration intentionally refuses to continue if the legacy custody chain or initial collection metadata is invalid.
- Record that v1 evidence metadata is fingerprinted as it exists during migration; the earlier v1 event signatures did not authenticate those metadata fields.
- Complete an external security and legal review before production use with real investigations.
