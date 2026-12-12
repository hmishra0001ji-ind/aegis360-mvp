# Aegis-360 MVP — Evidence-Gated Security Verification

Local, production-ready MVP demo.  
Core rule: `PASS / FAIL / UNKNOWN` → **UNKNOWN = BLOCK**.

## Features (MVP)
- Admin login (session cookie, bcrypt password hash, CSRF-protected forms)
- RBAC (admin/user)
- Projects / Users management (admin UI)
- Projects / Invariants / Findings / Evidence APIs
- Demo runners: BOLA/AuthZ, Race/Idempotency, Cache safety, GraphQL policy demo
- Gate decision API + CI gate endpoint
- Exportable JSON evidence report (`/report.json`)
- Dashboard UI + API docs
- Basic audit log, security headers, login rate limit
- Docker support

## Quick start (local)
```powershell
cd aegis360-mvp
copy .env.example .env
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -q
uvicorn app.main:app --reload
```
Open: http://127.0.0.1:8000  
Docs: http://127.0.0.1:8000/docs

Default admin: `admin@local.test` / `ChangeMe123!`

## Key endpoints
- `POST /gate` — decision from statuses
- `POST /ci/gate` — decision from project findings
- `POST /checks/authz-owner` — BOLA/fail-closed demo
- `GET /report.json` — exportable evidence report (auth required)

## Demo flow
1. Login as admin
2. Create project
3. Click “Run Demo Runners”
4. See findings
5. Download `/report.json`
6. Call `/ci/gate` for project

## Notes
- PoC/demo level runners included; production runners should execute real target tests.
- See `docs/poc-proof.md`.