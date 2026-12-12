# Aegis-360 MVP — Evidence-Gated Security Verification

Local, production-ready MVP demo.  
Core rule: `PASS / FAIL / UNKNOWN` → **UNKNOWN = BLOCK**.

## Features (MVP)
- Admin login (session cookie, bcrypt password hash)
- RBAC (admin/user)
- Projects / Invariants / Findings / Evidence APIs
- Gate decision API
- AuthZ owner-check demo (BOLA/fail-closed)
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
Open:
- App: http://127.0.0.1:8000
- API docs: http://127.0.0.1:8000/docs

Default admin (from `.env`): `admin@local.test` / `ChangeMe123!`

## Docker
```powershell
copy .env.example .env
docker compose up --build
```

## Demo checks
- `POST /gate` with `{"statuses":["PASS","UNKNOWN"]}` => BLOCK
- `POST /checks/authz-owner` with different actor/owner => BOLA blocked
- Missing policy => fail-closed deny

## Evidence
See `docs/poc-proof.md` (PoC 11/11 PASS for core controls).