@echo off
cd /d "%~dp0"
python -c "import tkinter, paramiko" 2>nul
if errorlevel 1 (
  echo Install Python 3 with Tk, then run: python -m pip install -r requirements.txt
  pause
  exit /b 1
)
start "" pythonw "%~dp0monitor.pyw"
