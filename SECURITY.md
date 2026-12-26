# Security policy

## Scope

CIPHER handles sensitive case, evidence, identity, and custody metadata. Do not submit real investigation data, credentials, personal data, or evidence files to public issues.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature for this repository when it is enabled. If private reporting is unavailable, contact the repository owner through a private channel before publishing technical details. Include the affected version or commit, impact, reproduction steps, and suggested mitigation. Do not attach live evidence or production secrets.

## Authentication and authorization

- Prefer \`CIPHER_AUTH_MODE=identity\` for multi-user deployments.
- Passwords are hashed using Python's scrypt implementation with random salts. Plaintext passwords are not stored.
- Session tokens are randomly generated, expire after a configurable 15-1440 minute period, and are stored as SHA-256 digests.
- Failed login attempts are throttled by an HMAC-derived email/source key. Raw source addresses are not stored in the throttle table.
- Roles are ADMIN, INVESTIGATOR, REVIEWER, and AUDITOR. Reviewers and auditors have read-only investigation access; only admins can manage user accounts.
- Disabling an account or resetting its password revokes its active sessions. The last active administrator cannot be demoted or disabled through the application.
- The legacy shared API token mode remains available for compatibility. It grants ADMIN-equivalent access and must not be used as a multi-user authorization boundary.

## Audit and custody integrity

- Application mutations and identity lifecycle events append HMAC-linked audit records in the same database transaction as the operation being recorded. Every append verifies the existing sequence first and refuses to extend a damaged chain.
- Custody events and evidence metadata retain their separate HMAC/fingerprint checks.
- Audit and custody tables have SQLite append-only triggers. These defend against ordinary application updates, not a privileged database administrator, direct file replacement, or a compromised host.
- Keep an independent audit export/retention copy outside the application database. The in-database HMAC chain is not an external immutable archive.
- Protect and back up the HMAC key separately. Losing or changing it without a key-version migration prevents verification of earlier events.

## Operational requirements

- Keep API and audit keys out of source control.
- Terminate TLS at an approved reverse proxy before allowing remote access.
- Restrict network access, encrypt database storage and backups, and test restore procedures.
- Keep the web console same-origin. Do not add third-party scripts or unsafe inline script allowances.
- The web console keeps its short-lived bearer token in browser sessionStorage. Treat same-origin script execution as trusted code and keep static assets reviewed.
- Apply operating-system file permissions to the SQLite database and backup files.
- Review login, account, and audit activity; test session revocation and recovery processes.

## Forensic and legal boundary

CIPHER stores metadata and a tamper-evident custody history. It does not ingest or preserve evidence binaries, establish the real-world identity of an operator independently, or certify legal admissibility. Caller-supplied evidence/custodian labels and local database controls are not substitutes for institutional identity proofing, evidence sealing, approved procedures, independent retention, and expert forensic validation.

Do not use CIPHER as the authoritative record for real investigations until the deploying organization has completed independent security testing, forensic process validation, privacy/legal review, identity-provider integration decisions, backup/restore validation, and external audit-retention design.
