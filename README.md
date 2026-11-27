# Private PKI and Certificate Lifecycle Manager (Group 7)

**Course:** CSSS 441 Software Security I
**Project:** Project 7 - Private PKI and Certificate Lifecycle Manager
**Group:** Group 7

## Project Overview

This project implements a two-tier private Certificate Authority (CA) and an automated certificate lifecycle management platform for a lab network. Every certificate lives for 30 days or less and renews automatically with zero downtime. Wrong hostnames, expired certificates, missing intermediates, and revoked certificates are detected and reported within a single scan cycle.

## Team Roles and Module Allocation (Group 7)

### Core Project 7 Deliverables

| Member Name | Student ID | Role | Assigned Modules |
| :--- | :--- | :--- | :--- |
| **Arnold Niikoi Djanie** | `1692642491` | Team Lead and PKI Architect | **Module 1 (Two-Tier CA):** Offline Root CA and Online Intermediate CA setup, documented key ceremonies, name constraints, and path-length limits.<br>**DevOps and Integration:** One-command Docker Compose setup, repository management, and Threat Model coordination. |
| **Peter Myles Etroo** | `1703154270` | ACME and Lab Infrastructure Lead | **Module 2 (ACME and Auto-Renewal):** `step-ca` ACME endpoint configuration and automated certificate issuance/renewal (<= 30-day lifespan) for 5+ NGINX lab services via `certbot`/`lego` with zero downtime. |
| **Aaron Tettey-Fio** | `1704456123` | Revocation and Crypto Engineer | **Module 3 (Revocation Infrastructure):** CRL and OCSP responder deployment.<br>**Failure-Injection Testing:** Automated client tests proving revoked, expired, missing-intermediate, and wrong-hostname certificates are refused. |
| **Osei Elvis** | `1703105081` | Backend and Inventory Service Lead | **Module 4 (TLS Inventory Service):** FastAPI backend and PostgreSQL database that connects to lab TLS endpoints and records issuer, expiry, key type/size, SANs, and chain completeness. |
| **Daniel Odame Lartey** | `1692180365` | Dashboard, Alerts and CT Lead | **Module 5 (Web Dashboard and Alerts):** Web UI displaying inventory health and triggering Email/Telegram alerts at 30, 7, and 1 days before expiry.<br>**Module 6 (CT Monitoring):** Certificate Transparency monitoring via the `crt.sh` API for unexpected issuance alerts. |
| **Edinam Afi Ezuh** | `1700135424` | TLS Grading and Security QA Lead | **Module 7 (TLS Policy and Grading):** Automated `testssl.sh` scanner integration and policy engine flagging anything below TLS 1.2 with AEAD cipher suites.<br>**Static Analysis and Verification:** Semgrep CI checks and before/after scan evidence collection. |

### Week 2 Practical Allocation (Input-Handling Kit)

| Member Name | Assigned Task | Implementation Path | Status |
| :--- | :--- | :--- | :--- |
| **Arnold Niikoi Djanie** | Repo initialization, project scaffolding, and CI | `docker-compose.yml`, `.github/workflows/ci.yml` | Completed |
| **Osei Elvis** | Task 1: Pydantic request validation schemas (types, lengths, formats, ranges) | `src/pki_lifecycle/validation/schemas.py` | Completed |
| **Peter Myles Etroo** | Task 2: PostgreSQL data-access module using parameterized queries only | `src/pki_lifecycle/database/repository.py` | Completed |
| **Daniel Odame Lartey** | Task 3: Auto-escaping template/UI rendering module for endpoint data | `src/pki_lifecycle/rendering/templates.py` | Completed |
| **Aaron Tettey-Fio** | Task 4a: 10 OWASP negative unit tests (quotes, SQLi payloads, malformed formats) | `tests/test_validation_negative.py` (Tests 1-10) | Completed |
| **Edinam Afi Ezuh** | Task 4b and 5: 10 OWASP negative unit tests (long strings, Unicode tricks, wrong types) and Semgrep remediation | `tests/test_validation_negative.py` (Tests 11-20) | Completed |

## Project Documentation

All formal deliverables, threat models, key ceremony logs, and technical reports are stored in [`docs/`](docs/):

- [System Architecture and Cryptographic Specification](docs/architecture.md) - Two-Tier CA design, X.509 constraints, and subsystem decomposition.
- [Threat Model and STRIDE Matrix](docs/threat-model/summary.md) - Level-1 DFD, 12 STRIDE threats, risk ratings, and chosen controls.
- [Documented Key Ceremony and CA Hierarchy](docs/key-ceremony/ceremony-notes.md) - Offline Root CA key ceremony protocols, custody sign-offs, and SHA-256 fingerprints.
- [Deployment and Operations Runbook](docs/operations/deployment-guide.md) - One-command deployment, port mapping, and troubleshooting guide.
- [REST API and OCSP/CRL Reference](docs/operations/api-reference.md) - Endpoint documentation and request/response schemas.
- [Failure-Injection and Security Bar Verification](docs/verification/failure-injection-tests.md) - Evidence verifying detection of revoked, expired, and misconfigured certificates.
- [TLS Configuration Policy and testssl.sh Evidence](docs/verification/tls-grading-and-testssl.md) - Before-and-after audit reports and AEAD cipher enforcement.
- [Certificate Transparency Monitoring](docs/verification/certificate-transparency.md) - Unexpected issuance detection via the `crt.sh` API.
- [Academic Final Report](docs/report/project-report.md) - Final project report covering design, verification, and member contributions.

## Tech Stack and Lab Environment

- **PKI and ACME Server:** `step-ca`, OpenSSL, `certbot` / `lego`
- **Lab Web Servers:** NGINX (5+ containerized internal endpoints)
- **Backend and Database:** Python (FastAPI), Pydantic, PostgreSQL
- **Security and Verification:** `testssl.sh`, `crt.sh` API, Semgrep, Pytest
- **Orchestration:** Docker Compose

## Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/Fazorrazor/group7-pki-lifecycle-manager.git
cd group7-pki-lifecycle-manager

# 2. Run the Week 2 Input-Handling Kit unit tests and Semgrep check
pytest tests/
semgrep scan --config auto .

# 3. Launch the PKI lab environment and dashboard
docker compose up --build -d
```
