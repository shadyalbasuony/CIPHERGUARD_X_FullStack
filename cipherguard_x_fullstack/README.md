# CIPHERGUARD X — Full-stack academic prototype

A local FastAPI application for encrypted digital-evidence storage, role-based access,
dual-approval requests, integrity verification, RSA-PSS signatures, and an HMAC-linked
audit trail.

## Requirements
- Windows 10/11
- Python 3.11 or newer
- Internet connection for the first dependency installation

## Run on Windows PowerShell

```powershell
cd path\to\cipherguard_x_fullstack
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and replace both secret values with long random strings. Then run:

```powershell
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000

The first account registered becomes `admin`. Later accounts are `investigator` by default.
The demo UI has a registration form. Do not expose this development server to the public internet.

## Run authentication and authorization tests

Install the test dependency and run the isolated authentication flow tests:

```powershell
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

These tests use a temporary SQLite database and temporary evidence storage; they do not
modify the project database or stored evidence.

## Administration and approval controls

Only active administrators can cast approval votes or access user management. Each approval
requires votes from two distinct administrators. Administrators can search accounts, promote
existing active accounts, and deactivate/reactivate accounts. User role and account status are
checked from SQLite for each request; deactivated accounts cannot use existing access tokens.

On startup, a non-destructive SQLite migration adds a nullable administrator-role snapshot to
approval votes and creates a unique index preventing duplicate votes per reviewer and request.
Existing vote rows are preserved; legacy votes without a recorded role do not count toward
new pending approval decisions.

## Implemented
- Argon2id password hashing
- JWT authentication
- RBAC checks on API routes
- AES-256-GCM file encryption
- RSA-OAEP wrapping of each random AES key
- SHA-256 evidence fingerprints
- RSA-PSS signatures over evidence metadata
- Dual approval by two distinct administrator/investigator accounts
- HMAC-SHA256 chained audit events
- Encrypted file storage on disk

## Important academic / security limitations
This is a classroom starter, not a certified forensic evidence platform. Keys are generated locally
and stored in the `keys/` directory; protect and back them up securely. The audit chain detects
changes only while its HMAC key remains secret. There is no trusted timestamp authority, external
key-management service, immutable/WORM storage, malware scanning, or production deployment
hardening. The initial-admin bootstrap is intended only for a fresh local database. Use synthetic
test files and accounts.

## Suggested team split (10 people)
1. Project integration and requirements
2. AES-GCM / RSA-OAEP crypto review
3. SHA-256 / RSA-PSS integrity module
4. Authentication and password policy
5. RBAC and authorization tests
6. Evidence upload/download API
7. Dual-approval workflow
8. Audit-chain verification and monitoring
9. Frontend UX
10. QA, documentation, and demo scenarios

## API documentation
After starting the server, open http://127.0.0.1:8000/docs
