# FIDO2 Passkey Authentication App

A passwordless web application implementing WebAuthn registration and login, passkey management, account recovery, and automated attack testing

## Overview

This project details the design, implementation, and validation of a passwordless authentication system based on FIDO2/WebAuthn. The application is built with FastAPI, py_webauthn, and PostgreSQL, and runs over HTTPS on localhost. Core capabilities include passkey registration and login, support for platform, synced, and virtual authenticators, server-side session management, passkey revocation, and account recovery using single-use codes. Security is validated through a pytest suite with a simulated authenticator, alongside a browser-based phishing demonstration, while authentication events are recorded in an audit log. No passwords are stored or accepted in any flow.

## Table of Contents

- [Overview](#overview)
- [System Architecture](#system-architecture)
  - [Logical Structure](#logical-structure)
  - [Components and Technologies](#components-and-technologies)
  - [Diagrams](#diagrams)
  - [API Endpoints](#api-endpoints)
- [Implementation Roadmap](#implementation-roadmap)
- [Getting Started](#getting-started)
- [Security Testing](#security-testing)
- [Limitations](#limitations)
- [Repository Structure](#repository-structure)

## System Architecture

### Logical Structure

**Client:** The browser serves the HTML/JavaScript interface and calls the WebAuthn API to create and use passkeys. Private keys stay with the authenticator and are never sent to the server.

**Server:** The FastAPI application acts as the Relying Party. It issues single-use challenges, verifies responses, manages sessions and recovery, and stores public keys, hashed tokens, and audit events in PostgreSQL.

### Components and Technologies

| Component | Technology | Notes |
|---|---|---|
| Web server | FastAPI 0.165.2, Uvicorn 0.55.0 | REST API with JSON |
| WebAuthn | py_webauthn 3.0.1 | Registration and assertion verification |
| Database | PostgreSQL 19.0, SQLAlchemy 2.1.10 | Six tables |
| Rate limiting | slowapi 0.1.10 | Applied to account recovery |
| HTTPS | mkcert 1.4.4 | Locally trusted certificates |
| Testing | pytest 9.2.0, httpx 0.29.0 | Simulated authenticator |

### Diagrams

#### Architecture

```mermaid
flowchart LR
    U[User] --> B[Browser]
    A[Authenticator] <-->|WebAuthn / CTAP2| B
    B <-->|HTTPS / JSON| S[FastAPI server]
    S <--> D[(PostgreSQL)]
```

#### Login flow

```mermaid
sequenceDiagram
    participant A as Authenticator
    participant B as Browser
    participant S as Server
    B->>S: POST /login/options
    S-->>B: Challenge and RP ID
    B->>A: navigator.credentials.get()
    A-->>B: Signed assertion
    B->>S: POST /login/verify
    S-->>B: Session cookie
```

### API Endpoints

| Group | Endpoints |
|---|---|
| Registration | `POST /register/options`, `POST /register/verify` |
| Login | `POST /login/options`, `POST /login/verify` |
| Account | `GET /me`, `POST /logout` |
| Passkeys | `GET /passkeys`, `POST /passkeys/options`, `POST /passkeys/verify`, `PATCH /passkeys/{id}`, `DELETE /passkeys/{id}` |
| Recovery | `POST /recovery/codes`, `POST /recovery/verify` |

## Implementation Roadmap

1. **Registration:** Passkey creation with required user verification and discoverable credentials.
2. **Login:** Challenge-based assertion verification, including origin, RP ID, ownership, and signature counter checks.
3. **Session Management:** Random session tokens stored as SHA-256 hashes, delivered in `HttpOnly`, `Secure`, `SameSite=Lax` cookies.
4. **Passkey Management:** Adding, renaming, and revoking passkeys, with protection against removing the last one without recovery codes.
5. **Account Recovery:** Ten single-use codes, rate limiting, and a restricted session that only allows enrolling a new passkey.
6. **Audit Logging:** Recording of successful and failed authentication events.
7. **Security Validation:** Automated attack scenarios and a phishing demonstration.

## Getting Started

### Requirements

Windows 11, Python 3.15.2, PostgreSQL 19.0, mkcert 1.4.4, and Google Chrome.

### 1. Install

```powershell
git clone https://github.com/runnerlast/fido2-passkey-app.git
cd fido2-passkey-app
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install fastapi==0.165.2 "uvicorn[standard]==0.55.0" webauthn==3.0.1 sqlalchemy==2.1.10 "psycopg[binary]==3.3.9" python-dotenv slowapi==0.1.10 pytest==9.2.0 httpx==0.29.0
```

### 2. Set up the database

Run `psql -U postgres`, then (replace `your_password`):

```sql
CREATE ROLE passkey_app WITH LOGIN PASSWORD 'your_password';
CREATE DATABASE passkey_db OWNER passkey_app;
CREATE DATABASE passkey_test OWNER passkey_app;
```

Create a `.env` file in the project root:

```
DATABASE_URL=postgresql+psycopg://passkey_app:your_password@localhost:5432/passkey_db
TEST_DATABASE_URL=postgresql+psycopg://passkey_app:your_password@localhost:5432/passkey_test
RP_ID=localhost
ORIGIN=https://localhost:8000
CHALLENGE_TTL_SECONDS=120
SESSION_TTL_SECONDS=86400
```

Create the tables:

```powershell
python -c "from app.database import Base, engine; import app.models; Base.metadata.create_all(engine)"
```

### 3. Create HTTPS certificates

```powershell
mkdir certs
mkcert -install
mkcert -cert-file certs\localhost.pem -key-file certs\localhost-key.pem localhost 127.0.0.1
```

### 4. Run

```powershell
uvicorn app.main:app --reload --ssl-certfile certs\localhost.pem --ssl-keyfile certs\localhost-key.pem
```

Open <https://localhost:8000/static/index.html>.

## Security Testing

Run the automated tests (the tables in `passkey_test` are dropped and recreated for each test):

```powershell
python -m pytest -v
```

| Scenario | Expected result |
|---|---|
| Response from a foreign origin | Rejected (401) |
| Replayed response or expired challenge | Rejected (401) |
| Another user's passkey | Rejected (401) |
| Signature counter not increasing | Rejected (401) |
| Modified `clientDataJSON` | Rejected (401) |
| Request with a foreign `Origin` header | Rejected (403) |
| Repeated wrong recovery codes | Account recovery locked (401) |
| Too many recovery requests | Rate limited (429) |
| Recovery session calling full-access endpoints | Rejected (403) |
| Reused recovery code | Rejected (401) |

### Phishing demonstration

1. As administrator, add `127.0.0.1 loca1host` to `C:\Windows\System32\drivers\etc\hosts`.
2. Create a certificate for the fake domain:

```powershell
mkcert -cert-file certs\phish.pem -key-file certs\phish-key.pem loca1host
```

3. With the app running, start the phishing server in a second terminal:

```powershell
uvicorn phish.phish_server:app --port 8001 --ssl-certfile certs\phish.pem --ssl-keyfile certs\phish-key.pem
```

4. Open <https://loca1host:8001/static/index.html> and try to log in. The browser should raise a `SecurityError`.

## Limitations

- Tested only on localhost, on one machine, with Chrome.
- Automated tests use a simulated authenticator.
- IP rate limiting covers account recovery only.
- Registration reveals whether a username is already taken.
- This is an academic project and is not production-ready.

## Repository Structure

```
fido2-passkey-app/
├── app/
│   ├── routes/
│   ├── main.py
│   ├── config.py
│   ├── database.py
│   ├── models.py
│   ├── limiter.py
│   ├── challenges.py
│   ├── sessions.py
│   └── audit.py
├── phish/
├── static/
├── tests/
├── report.pdf
└── README.md
```
