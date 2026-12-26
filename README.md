# CIPHER: Cybercrime Investigation and Intelligence Network

CIPHER is an API-first cybercrime investigation workspace for case records, evidence metadata, custody transfers, investigator identity, and audit history. Version 0.6.0 includes named-user authentication, role-based authorization, a responsive same-origin browser console, and SQLite or PostgreSQL persistence.

> **Forensic boundary:** CIPHER records evidence metadata and custody events. It does not upload, store, inspect, or analyze evidence files. Its in-database HMAC chains are tamper-evident against ordinary application writes, not a certified forensic chain-of-custody system and not proof of an operator's real-world identity. Complete organizational legal, forensic, privacy, and security approval before using it for real investigations.

## Capabilities

- Browser workspace for sign-in, case discovery, case registration, evidence metadata registration, custody-chain review, and custodian transfers.
- Case filtering by status, priority, and bounded free-text search.
- Evidence filtering by reference, SHA-256 digest, and bounded free-text search.
- Investigator accounts with scrypt password hashes and opaque, expiring bearer sessions.
- Role-based authorization for ADMIN, INVESTIGATOR, REVIEWER, and AUDITOR.
- Local interactive administrator provisioning with \`cipher-admin create-user\`.
- User creation, role changes, account disabling, and session revocation.
- Database-backed login throttling and last-active-administrator protection.
- HMAC-linked application audit events for account lifecycle and case/evidence/custody mutations.
- HMAC-SHA-256 custody history, evidence metadata fingerprints, append-only enforcement in SQLite and PostgreSQL, and guarded SQLite v1/v2 schema migrations.
- PostgreSQL-backed case, evidence, user, session, custody, and audit records with transactional writes and database-level append-only triggers.
- Streaming local-file SHA-256 utility. Evidence files are never sent to CIPHER.
- GitHub Actions quality checks and a non-root, read-only Docker Compose profile.

## Requirements

- Python 3.12 or later.
- pip.
- PostgreSQL 13 or later when using the PostgreSQL backend; SQLite remains available for local single-node use.
- Docker Engine and the Docker Compose plugin for container deployment.

## Local installation

### PowerShell

\`\`\`powershell
py -3.13 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

$env:CIPHER_AUTH_MODE = "identity"
$env:CIPHER_AUDIT_HMAC_KEY = [Convert]::ToHexString(
    [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
).ToLower()
$env:CIPHER_DATABASE_PATH = "data/cipher.db"
$env:CIPHER_SESSION_TTL_MINUTES = "720"

python main.py
\`\`\`

In a second PowerShell window using the same environment values and database path, provision the first administrator:

\`\`\`powershell
cipher-admin create-user --email admin@example.org --display-name "CIPHER Administrator" --role ADMIN
\`\`\`

The CLI prompts twice for the password. Passwords are not accepted as command-line arguments or environment variables.

### Linux or macOS

\`\`\`bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

export CIPHER_AUTH_MODE=identity
export CIPHER_AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
export CIPHER_DATABASE_PATH="data/cipher.db"
export CIPHER_SESSION_TTL_MINUTES=720

python main.py
\`\`\`

In another terminal, export the same database path and audit key, activate the environment, and run:

\`\`\`bash
cipher-admin create-user --email admin@example.org --display-name "CIPHER Administrator" --role ADMIN
\`\`\`

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in. API documentation is disabled unless \`CIPHER_ENABLE_DOCS=true\`; enable it only in a trusted development environment.

## Docker deployment

Copy the environment example and configure the audit key:

\`\`\`bash
cp .env.example .env
\`\`\`

Set a unique random \`CIPHER_AUDIT_HMAC_KEY\` in \`.env\`. Keep \`CIPHER_AUTH_MODE=identity\`. Build and start the service:

\`\`\`bash
docker compose up --build -d
docker compose ps
docker compose logs --tail=100 cipher
\`\`\`

Provision the first administrator interactively inside the running container:

\`\`\`bash
docker compose exec cipher cipher-admin create-user --email admin@example.org --display-name "CIPHER Administrator" --role ADMIN
\`\`\`

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Compose binds the service to loopback only, persists SQLite data in a named volume, runs as a non-root user, drops Linux capabilities, enables a read-only container filesystem, and sets a health check. Put an approved TLS reverse proxy and network policy in front of the service before permitting remote access. Do not expose the container port directly to the public internet.

### PostgreSQL deployment

The PostgreSQL overlay starts a separate PostgreSQL service with a persistent volume and waits for the database health check before starting CIPHER. Set a strong password and the PostgreSQL DSN in the project \`.env\` file:

\`\`\`bash
POSTGRES_DB=cipher
POSTGRES_USER=cipher
POSTGRES_PASSWORD=<use-a-long-random-hex-secret>
CIPHER_DATABASE_URL=postgresql://cipher:<same-secret>@postgres:5432/cipher
\`\`\`

Use a URL-safe hexadecimal password so it does not need URL encoding. Then start the PostgreSQL deployment:

\`\`\`bash
docker compose -f compose.yaml -f compose.postgres.yaml up --build -d
docker compose -f compose.yaml -f compose.postgres.yaml ps
docker compose -f compose.yaml -f compose.postgres.yaml logs --tail=100 cipher postgres
docker compose -f compose.yaml -f compose.postgres.yaml exec cipher cipher-admin create-user --email admin@example.org --display-name "CIPHER Administrator" --role ADMIN
\`\`\`

The application creates the PostgreSQL schema on first startup and tracks it in \`cipher_schema_migrations\`. PostgreSQL uses transaction-scoped advisory locks for globally sequenced audit appends and database triggers that reject updates/deletes to evidence metadata, custody events, and application audit events. The same identity mode, roles, APIs, and browser console work with either backend.

To stop the stack while retaining both database volumes:

\`\`\`bash
docker compose -f compose.yaml -f compose.postgres.yaml down
\`\`\`

Do not expose PostgreSQL publicly. Use private networking, TLS for remote database connections, restricted database credentials, encrypted backups, and a tested restore process. The PostgreSQL service is a deployment example, not a managed or high-availability database.


Stop without deleting persisted data:

\`\`\`bash
docker compose down
\`\`\`

## Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| \`CIPHER_AUTH_MODE\` | \`token\` | \`identity\` enables investigator accounts and RBAC; \`token\` preserves legacy shared-token mode. |
| \`CIPHER_API_TOKEN\` | Empty | Required only in token mode; minimum 32 bytes. It grants ADMIN-equivalent API access. |
| \`CIPHER_AUDIT_HMAC_KEY\` | Empty | Required in both modes; minimum 32 bytes and must be protected separately from the database. |
| \`CIPHER_SESSION_TTL_MINUTES\` | \`720\` | Identity session lifetime, 15-1440 minutes. |
| \`CIPHER_DATABASE_PATH\` | \`data/cipher.db\` | File-backed SQLite database path when no PostgreSQL DSN is set. |
| \`CIPHER_DATABASE_URL\` | Empty | Optional \`postgres://{q} or \`postgresql://{q} DSN. When set, it takes precedence over \`CIPHER_DATABASE_PATH\`. |
| \`CIPHER_ENABLE_DOCS\` | \`false\` | Enables \`/docs\` and \`/openapi.json\`. |
| \`CIPHER_HOST\` | \`127.0.0.1\` | Local \`main.py\` bind address. |
| \`CIPHER_PORT\` | \`8000\` | Local \`main.py\` port. |

The application does not automatically load a \`.env\` file when run directly with Python. Docker Compose loads \`.env\` automatically.

## Roles and permissions

| Role | Case/evidence/custody reads | Case/evidence/custody writes | User administration | Audit trail |
|---|---:|---:|---:|---:|
| ADMIN | Yes | Yes | Yes | Yes |
| INVESTIGATOR | Yes | Yes | No | No |
| REVIEWER | Yes | No | No | No |
| AUDITOR | Yes | No | No | Yes |

Identity mode rejects missing, expired, revoked, or disabled-account sessions. A disabled account cannot log in. Disabling an account or resetting its password revokes all active sessions. The application prevents demotion or disabling of the last active administrator.

The local \`cipher-admin\` command provisions the first administrator through filesystem/database access. Protect the host or container exec permission accordingly.

## API overview

All \`/api/v1\` endpoints except login require a bearer credential. Existing case/evidence list response shapes remain unchanged.

| Method | Endpoint | Description |
|---|---|---|
| \`GET\` | \`/healthz\` | Readiness check. |
| \`POST\` | \`/api/v1/auth/login\` | Exchange an email/password for a short-lived session in identity mode. |
| \`GET\` | \`/api/v1/auth/me\` | Return the authenticated principal. |
| \`POST\` | \`/api/v1/auth/logout\` | Revoke the current session. |
| \`GET\` | \`/api/v1/users\` | List users (ADMIN). |
| \`POST\` | \`/api/v1/users\` | Create a user (ADMIN). |
| \`PATCH\` | \`/api/v1/users/{user_id}\` | Change role, active state, display name, or password (ADMIN). |
| \`GET\` | \`/api/v1/audit-events\` | Verify and list the application audit chain (ADMIN/AUDITOR). |
| \`POST\` | \`/api/v1/cases\` | Create a case (ADMIN/INVESTIGATOR). |
| \`GET\` | \`/api/v1/cases\` | List, filter, and search cases. |
| \`GET\` | \`/api/v1/cases/{case_id}\` | Retrieve a case. |
| \`PATCH\` | \`/api/v1/cases/{case_id}\` | Update case details (ADMIN/INVESTIGATOR). |
| \`POST\` | \`/api/v1/cases/{case_id}/evidence\` | Register evidence metadata and initial custody. |
| \`GET\` | \`/api/v1/cases/{case_id}/evidence\` | List, filter, and search evidence metadata. |
| \`POST\` | \`/api/v1/evidence/{evidence_id}/custody-transfers\` | Record a custody transfer. |
| \`GET\` | \`/api/v1/evidence/{evidence_id}/custody-chain\` | Read and verify the custody chain. |

Case list parameters: \`status\`, \`priority\`, \`q\`, \`limit\`, and \`offset\`. Evidence list parameters: \`reference\`, \`sha256_digest\`, \`q\`, \`limit\`, and \`offset\`. Search terms are limited to 120 characters and SQL wildcard characters are treated literally.

Example case search:

\`\`\`bash
curl -G http://127.0.0.1:8000/api/v1/cases \\
  -H "Authorization: Bearer $TOKEN" \\
  --data-urlencode "status=UNDER_REVIEW" \\
  --data-urlencode "priority=HIGH" \\
  --data-urlencode "q=account access"
\`\`\`

Hash an evidence file locally and register only the digest and metadata:

\`\`\`bash
cipher-hash ./evidence-export.zip
\`\`\`

CIPHER never receives the file. In identity mode, the authenticated account display name is recorded as the submitting operator and custody-transfer actor rather than trusting a caller-supplied identity label.

## Application and audit architecture

\`\`\`text
Browser console / API clients
             |
      FastAPI + Pydantic
             |
    Authentication + RBAC
       |            |
   Sessions      IdentityStore
       |            |
       +---- SQLite v3 / PostgreSQL v3 -----+
       | users, sessions, login failures    |
       | cases, evidence, custody events    |
       | HMAC-linked application audit log  |
       +------------------------------------+
\`\`\`

The browser console is served from the same FastAPI origin. It uses local static assets, browser \`sessionStorage\` for the short-lived bearer token, and a restrictive content security policy. No third-party frontend runtime is required.

Application audit events are appended inside the same database transaction as the corresponding account/case/evidence/custody mutation. Both audit reads and new audit appends verify the entire existing HMAC-linked sequence first; a damaged history blocks further audited writes rather than being silently extended. This full-history verification is deliberately conservative and adds work proportional to audit-history size. Login-failure throttling stores only an HMAC-derived identifier, not the raw email/source address.

## Database migrations

The schema version is v3 for both backends. SQLite stores its version in ${q}PRAGMA user_version${q}; PostgreSQL records it in ${q}cipher_schema_migrations${q}.

- New SQLite and PostgreSQL databases are initialized directly at v3.
- Existing v2 databases receive additive user, session, application-audit, and login-throttling tables.
- Existing v1 databases first pass the original v1-to-v2 custody-history and collection-metadata verification, then receive the v2-to-v3 identity schema.
- Invalid legacy custody history still blocks startup. Never edit an invalid custody record to force migration.
- PostgreSQL initialization is for a new PostgreSQL database. Setting ${q}CIPHER_DATABASE_URL${q} does not copy records from an existing SQLite database; keep the source file and audit key intact until a separately reviewed migration/import has been completed and verified.

Before upgrading, stop the service or make a supported SQLite backup. Keep the original database and exact \`CIPHER_AUDIT_HMAC_KEY\`. The historical v1 metadata limitation remains: v1 custody signatures did not authenticate evidence metadata, so v2 migration can only fingerprint the metadata as it exists at migration time.

## Tests and quality checks

\`\`\`bash
python -m pip install -e ".[dev]"
# Set CIPHER_TEST_DATABASE_URL to a disposable PostgreSQL test database to run integration tests.
pytest
ruff format --check .
ruff check .
python -m compileall -q src tests
\`\`\`

The test suite covers API workflows, authentication, authorization, session expiration/revocation, login throttling, user lifecycle rules, search filters, evidence immutability, custody HMAC verification, audit-chain tampering, and v1/v2 schema migration.

## Security and operational limitations

- Token mode is retained only for compatibility and maps one shared token to ADMIN. Use identity mode for multi-user use.
- The application audit chain is stored in the same database. A privileged SQLite administrator, PostgreSQL owner/superuser, or compromised host can bypass database triggers; export audit records to separately controlled immutable storage for production operations.
- The browser console uses per-tab \`sessionStorage\`. Use HTTPS, a trusted reverse proxy, strict source review, and no third-party scripts. A future hardened internet-facing deployment should consider an HttpOnly cookie/BFF session design or a managed identity provider.
- SQLite is appropriate for controlled single-node use. PostgreSQL provides transactional multi-client persistence for shared investigation workspaces, but it does not by itself provide high availability, tenant isolation, case-level assignment rules, or external audit retention.
- CIPHER does not yet implement institutional identity proofing, MFA/SSO, case-level tenancy or assignment isolation, evidence-binary preservation, forensic examination, or certified legal workflows.
- No live production host, DNS, deployment credentials, external immutable storage, or institutional identity provider is configured by this repository alone.

Complete independent security testing, legal/privacy review, backup/restore verification, institutional identity integration, external audit retention, and forensic procedure validation before real-case production use.

## Troubleshooting

- **Health returns 503:** confirm the audit HMAC key is at least 32 bytes. In token mode, also confirm the API token is at least 32 bytes and differs from the audit key.
- **Login returns 401:** confirm the account is active and the email/password are correct. Responses intentionally do not reveal whether an account exists.
- **Login returns 429:** wait for the 15-minute failed-login window to expire.
- **API returns 403:** check the user's role; REVIEWER/AUDITOR roles are read-only.
- **Audit verification returns 409:** stop writes, preserve the database and key, and investigate the chain. Do not rewrite the audit records.
- **Migration fails:** preserve the original database and audit key. Invalid v1 custody history intentionally blocks startup.
- **PostgreSQL connection fails:** check the DSN host/port, credentials, database grants, private-network reachability, and TLS settings. The service will not silently fall back to SQLite when a PostgreSQL DSN is configured.
- **Browser cannot reach the service:** use the same origin as the API and ensure the container is bound to the intended local/reverse-proxy interface.
