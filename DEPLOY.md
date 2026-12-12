# Deploy Aegis-360 MVP (Professional)

## Option 1 — Render (recommended)
1. Push this repo to GitHub.
2. In Render: **New +** → **Blueprint** (or Web Service) → connect repo.
3. Render will detect `render.yaml`.
4. Set env vars (if needed):
   - `APP_ENV=production`
   - `SECRET_KEY` (generate strong value)
   - `ADMIN_EMAIL` / `ADMIN_PASSWORD`
5. Deploy.

Start command:
```bash
uvicorn app.main:app --host 0.0.0.0 --port $PORT
```

## Option 2 — Docker
```bash
docker compose up --build
```

## Option 3 — VPS
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export APP_ENV=production
export SECRET_KEY='change-this'
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## After deploy
- Open `/login`
- Login with admin env credentials
- Create project and run checks
- Use `/report.json` and `/ci/gate` for evidence gate
