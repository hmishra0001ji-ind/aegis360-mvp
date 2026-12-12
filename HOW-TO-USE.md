# Aegis-360 — How to Use (MVP)

## What this does
Aegis-360 tests a web app and gives evidence-based results:
- **PASS** = verified safe (evidence present)
- **FAIL** = issue found (evidence present)
- **UNKNOWN** = not proven yet (**BLOCK** / no silent pass)

Use it to check your own local or deployed project.

---

## 1) Run Aegis-360 (local)
```powershell
cd C:\Users\hmish.H\Desktop\aegis360-mvp
run.bat
```
Open: `http://127.0.0.1:8000`

**Login (default):**
- Email: `admin@local.test`
- Password: `ChangeMe123!`

---

## 2) Create a project
Dashboard → **Create project**
- Name: your app name (e.g. `BIT Unified Portal`)
- Owner: team name

---

## 3) Run checks

### A. Real local checks (built-in demo runners)
Dashboard → **Run real local checks** → select project → Run.
Runs:
- BOLA/AuthZ check
- Race/Idempotency check
- Cache header check
- GraphQL auth/batching check

### B. Deployed/Running URL checks (your real target)
Dashboard → **Run Deployed URL Checks**

Example (local target):
- Base URL: `http://localhost:3000`
- Health path: `/api/health`
- Protected path: `/api/admin/users` (a real protected endpoint; should return 401/403 without auth)

Example (deployed target):
- Base URL: `https://your-app.com`

This checks health, HTTPS, security headers, CORS, cache header, protected endpoint auth.

---

## 4) See results
- Dashboard → **Recent findings** (PASS/FAIL/UNKNOWN)
- JSON report: `http://127.0.0.1:8000/report.json`
- Solutions/playbook (all 120): `http://127.0.0.1:8000/solutions`
- API docs: `http://127.0.0.1:8000/docs`

---

## 5) CI Gate (release decision)
POST `/ci/gate`
```json
{
  "project_id": 1,
  "version": "local",
  "min_pass_count": 1
}
```
If any finding is UNKNOWN/FAIL (per gate rules), release is blocked.

---

## 6) How to convert UNKNOWN → PASS (practical)
1. Pick a real target (local/deployed).
2. Run checks and collect evidence.
3. Open **Solutions (120)** page for test/fix plan of each issue.
4. Fix FAIL issues in target app/config.
5. Re-run checks (retest).
6. Mark PASS only when evidence confirms.

---

## 7) Example: test `bit-unified-portal`
```powershell
git clone https://github.com/hmishra0001ji-ind/bit-unified-portal.git
cd bit-unified-portal
copy .env.example .env
npm install
npm start
```
Then in Aegis-360 use:
- Base URL: `http://localhost:3000`
- Health path: `/api/health`
- Protected path: a real protected API endpoint

---

## Important
- Test only your own apps or authorized targets.
- UNKNOWN means “not proven”, not “safe”.
- Current 120-matrix status is evidence-based (PASS only with proof).