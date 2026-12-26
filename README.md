# CIPHER: Cybercrime Investigation and Intelligence Network

CIPHER is an API-first registry for cybercrime investigation cases, digital-evidence metadata, and custody transfers. It provides a small foundation that can be run locally or in a hardened Docker container.

> **Important scope boundary:** CIPHER stores metadata only. It does not upload, store, inspect, or analyze evidence files. Its HMAC-linked event history is tamper-evident within the application, not a certified forensic chain-of-custody system and not proof of an operator's identity. Do not use it for real investigations until your organization has completed legal, forensic, privacy, and security review.

## Features

- Create, list, retrieve, and update case records.
- Filter cases by status and priority, or search references and descriptive fields using bounded free text.
- Register evidence metadata against a case, including the file's SHA-256 digest and byte count.
- Search evidence metadata by reference, SHA-256 digest, or bounded free text.
- Bind a canonical evidence-record fingerprint into every HMAC-signed custody event and detect evidence-metadata changes during chain verification.
- Hash local files with the streaming `cipher-hash` command without uploading them.
- Record initial collection and sequential custodian transfers.
- Link custody events with HMAC-SHA-256 and verify the chain on reads and before transfers.
- Enforce append-only evidence metadata and custody events in SQLite, with transaction-based writes.
- Upgrade existing schema v1 databases to v2 only after validating the legacy custody chain and collection metadata.
- Require a bearer token for all API routes; missing, short, or reused secrets fail closed.
- Validate inputs, reject unknown fields, bound pagination and search terms, and emit basic security headers.
- Provide GitHub Actions quality checks and a non-root, read-only Docker deployment profile.

## Requirements

- Python 3.12 or later and pip.
- Docker Engine with the Compose plugin for container deployment.

## Install and run locally

**PowerShell:**

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
$env:CIPHER_API_TOKEN = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLower()
$env:CIPHER_AUDIT_HMAC_KEY = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLower()
$env:CIPHER_DATABASE_PATH = "data/cipher.db"
python main.py
```

**Linux or macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
export CIPHER_API_TOKEN="$(openssl rand -hex 32)"
export CIPHER_AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
export CIPHER_DATABASE_PATH="data/cipher.db"
python main.py
```

Generate two independent random secrets of at least 32 bytes. Keep them outside source control and use separate values for each environment. The application reads environment variables directly; it does not automatically load a `.env` file. `.env.example` lists the supported settings.

The local entry point binds to `127.0.0.1:8000`. The readiness endpoint is `GET /healthz`. API documentation is disabled unless `CIPHER_ENABLE_DOCS=true` is set. Enable it only in a trusted development environment.

## Configuration

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `CIPHER_API_TOKEN` | Yes | Empty | Bearer token, minimum 32 bytes. |
| `CIPHER_AUDIT_HMAC_KEY` | Yes | Empty | Independent custody-event HMAC key, minimum 32 bytes. |
| `CIPHER_DATABASE_PATH` | No | `data/cipher.db` | SQLite database file path. |
| `CIPHER_ENABLE_DOCS` | No | `false` | Enables `/docs` and `/openapi.json` when `true`. |
| `CIPHER_HOST` | No | `127.0.0.1` | Bind address for `python main.py`. |
| `CIPHER_PORT` | No | `8000` | Port for `python main.py`. |

The API and HMAC secrets must be different. Every `/api/v1` route requires `Authorization: Bearer <CIPHER_API_TOKEN>`. The unauthenticated health endpoint returns readiness only and reports `503` when secrets or database connectivity are not ready.

## API overview

All request bodies reject unexpected fields. Case and evidence lists support `limit` (1-100) and `offset` (0 or greater). Case listing also accepts `status`, `priority`, and `q` (1-120 characters). Evidence listing accepts `reference`, `sha256_digest` (exactly 64 hexadecimal characters), and `q` (1-120 characters). Search treats `%`, `_`, and `!` as literal input, not SQL wildcard syntax. Optional filters can be combined; existing list response shapes are unchanged.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/healthz` | Service readiness. |
| `POST` | `/api/v1/cases` | Create a case. |
| `GET` | `/api/v1/cases` | List, filter, and search cases. |
| `GET` | `/api/v1/cases/{case_id}` | Retrieve a case. |
| `PATCH` | `/api/v1/cases/{case_id}` | Update case details, status, or priority. |
| `POST` | `/api/v1/cases/{case_id}/evidence` | Register evidence metadata and initial custody. |
| `GET` | `/api/v1/cases/{case_id}/evidence` | List, filter, and search evidence metadata for a case. |
| `POST` | `/api/v1/evidence/{evidence_id}/custody-transfers` | Record a custody transfer. |
| `GET` | `/api/v1/evidence/{evidence_id}/custody-chain` | Read and verify the custody chain. |

### Filtering examples

Find active high-priority cases whose metadata contains the phrase `account access`:

```bash
curl -G http://127.0.0.1:8000/api/v1/cases \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "status=UNDER_REVIEW" \
  --data-urlencode "priority=HIGH" \
  --data-urlencode "q=account access"
```

Find an evidence record using its exact SHA-256 digest and a text term:

```bash
curl -G "http://127.0.0.1:8000/api/v1/cases/<CASE_ID>/evidence" \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "sha256_digest=<64_HEX_CHAR_SHA256>" \
  --data-urlencode "q=network capture"
```

### Example workflow

Set `TOKEN` to the configured bearer token. Create a case:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/cases \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"reference":"CIPHER-2026-001","title":"Account access report","incident_type":"ACCOUNT_COMPROMISE","priority":"HIGH"}'
```

Hash an evidence file locally, then use its digest and size in the evidence metadata request:

```bash
cipher-hash ./evidence-export.zip
```

Register metadata using the case ID returned above and the actual values emitted by `cipher-hash`:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/cases/<CASE_ID>/evidence \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"reference":"EVIDENCE-001","description":"Exported log archive","submitted_by":"Investigator A","initial_custodian":"Evidence Unit","acquired_at":"2026-12-22T10:30:00Z","sha256_digest":"<64_HEX_CHAR_SHA256>","size_bytes":4096,"media_type":"application/zip"}'
```

Replace the example digest and size with the actual file-hash output. CIPHER does not receive the file. A custody transfer must name the current custodian in `from_custodian`; timestamps must include a timezone and cannot move backwards.

## Architecture

```text
API client -- bearer token --> FastAPI + Pydantic validation
                                  |
                                  v
                            SQLite repository
                              |         |
                        case/evidence   HMAC-SHA-256
                          metadata      custody events
                              |         |
                              +---- append-only event table

Case/evidence search --> parameterized query layer --> indexed SQLite filters
```

The package is in `src/cipher/`: `api.py` defines routes, `schemas.py` validates data, `database.py` manages SQLite transactions and custody history, `queries.py` implements indexed, parameterized discovery filters, `security.py` handles authentication and HMACs, `hashfile.py` hashes local files, and `config.py` reads settings.

## Tests and quality checks

```bash
python -m pip install -e ".[dev]"
pytest
ruff format --check .
ruff check .
python -m compileall -q src tests
```

Tests use temporary SQLite databases and cover case workflows, authentication, validation, evidence registration, custody transfers, append-only enforcement, HMAC tamper detection, file hashing, and case/evidence search filters.

## Docker deployment

Copy `.env.example` to `.env`, set two unique random secrets, then run:

```bash
docker compose up --build -d
docker compose ps
docker compose logs --tail=100 cipher
```

Compose binds only to `127.0.0.1:8000`, persists database data in a named volume, runs as a non-root user, drops Linux capabilities, and uses a read-only container filesystem. Place an approved TLS reverse proxy in front of the service before enabling remote access. Do not expose the API directly to the public internet.

Stop without deleting persisted data:

```bash
docker compose down
```

## Database schema migration

New databases are created with schema v2. Existing schema v1 databases are upgraded automatically when the service starts. The migration verifies the legacy HMAC event chain and checks that the original collection event agrees with the registered submitter, initial custodian, and acquisition timestamp. It does not silently repair or re-sign an invalid history.

**Before upgrading:** stop the old service or use a supported SQLite backup method, keep a recoverable copy of the database, and retain the exact CIPHER_AUDIT_HMAC_KEY that signed the v1 events. The migration refuses to run if that key is missing or too short, if any legacy custody event is invalid, or if collection metadata conflicts with the signed first event. Preserve the original database and investigate any migration failure instead of editing audit rows.

**Historical limitation:** v1 HMAC signatures did not include evidence metadata. During migration, CIPHER fingerprints the metadata as it exists at upgrade time and binds it to the new v2 event chain. This protects metadata from undetected changes after migration, but it cannot prove that the v1 metadata was never altered before the upgrade. Record this limitation in the investigation's migration record.

After a successful upgrade, read each evidence custody chain and confirm `chain_valid` is true before resuming normal operations.

## Troubleshooting

- **Health returns `503`:** verify both secrets are set, each is at least 32 bytes, the values differ, and the database path is writable.
- **API returns `401`:** send the exact configured bearer token in the `Authorization` header.
- **Evidence registration returns `422`:** check the SHA-256 value (64 hexadecimal characters), timezone-aware acquisition timestamp, media type, and required metadata fields.
- **Transfer returns `409`:** read the custody chain; the supplied `from_custodian` must equal its current custodian and the event timestamp must not precede the previous event.
- **Custody chain reports invalid:** stop recording transfers, preserve the database and key, and investigate the source of the change. Do not rewrite audit records to force a valid result.
- **Schema migration fails:** keep the original database unchanged, confirm the original audit HMAC key is configured, and review the reported integrity error. An invalid v1 history blocks startup intentionally.
- **Cannot connect remotely:** local-only binding is intentional. Configure an approved TLS reverse proxy and network policy rather than changing the service to bind publicly.

## Security and operational limitations

Case descriptions, evidence references, and custodian names may be sensitive. Use encrypted storage and backups, tested restores, least-privilege access, monitored access logs, and a managed secret store. Protect and back up the HMAC key separately; changing or losing it without a key-version migration will prevent verification of earlier event hashes.

The current service has one shared bearer token, trusts caller-supplied actor and custodian labels, and does not provide identity verification, fine-grained roles, multi-tenant isolation, external immutable audit retention, evidence-file storage, or forensic analysis. SQLite triggers protect against ordinary application updates, not a privileged database administrator. Schema v2 binds evidence metadata to the custody chain, but v1 migration can only fingerprint the metadata present at upgrade time and cannot establish its historical integrity. Obtain organization-specific legal, privacy, security, and forensic approval before production use.
