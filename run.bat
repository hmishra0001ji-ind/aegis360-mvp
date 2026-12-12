@echo off
cd /d %~dp0

if not exist .venv (
  echo Creating virtual environment...
  python -m venv .venv
)

call .venv\Scripts\activate.bat

echo Installing/checking dependencies...
pip install -r requirements.txt >nul

echo Starting Aegis-360...
echo Open http://127.0.0.1:8000
start "" http://127.0.0.1:8000
uvicorn app.main:app --reload
