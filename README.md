# Aegis-360 MVP — Evidence-Gated Security Verification

> Practical demo: security findings pass only when evidence proves them.  
> Core rule: `PASS / FAIL / UNKNOWN` → **UNKNOWN = BLOCK** (no silent pass).

## Why this exists
Most tools (SAST/DAST/WAF/SCA scanners) are useful but partial. They can miss business-logic/auth/lifecycle gaps or create false confidence.  
Aegis-360 uses their signals, but makes **evidence** the final gate.

## What this MVP proves
This MVP demonstrates key controls:
- **Fail-closed authZ** (missing policy => deny)
- **BOLA/IDOR protection** (owner-only object access)
- **Idempotency / race-safety concept** (no double action)
- **Evidence gate** (`UNKNOWN` blocks release)

## Quick start (Windows PowerShell)
```powershell
cd aegis360-mvp
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -q
uvicorn app.main:app --reload
```

Open API docs: http://127.0.0.1:8000/docs

## Demo (API)
### 1) Health
`GET /health`

### 2) Gate blocks unknown (no silent pass)
`POST /gate`
```json
{ "statuses": ["PASS", "UNKNOWN"] }
```
Response:
```json
{ "decision": "BLOCK", "reason": "UNKNOWN present (no silent pass)" }
```

### 3) BOLA blocked
`POST /checks/authz-owner`
```json
{ "actor_user_id": "u1", "owner_user_id": "u2", "policy_exists": true }
```
Response:
```json
{ "allowed": false, "reason": "DENY: not owner (BOLA blocked)", "status": "FAIL" }
```

### 4) Missing policy fail-closed
```json
{ "actor_user_id": "u1", "owner_user_id": "u1", "policy_exists": false }
```
Response: denied (fail-closed).

## PoC Proof (already run)
Core logic proof (local): **11/11 PASS**  
See: `docs/poc-proof.md`

## Project structure
```text
app/
  main.py      # FastAPI endpoints
  models.py    # SQLModel tables
  db.py        # SQLite setup
  gate.py      # Evidence gate + authZ logic
tests/
  test_gate.py
  test_api.py
docs/
  poc-proof.md
```

## Roadmap
- AuthZ/BOLA/BFLA/BOPLA full matrix
- Race/idempotency test runner
- Cache/parser/GraphQL verification
- CI/CD release gate integration
- Auto regression from findings

## License
MIT (add LICENSE file if publishing)