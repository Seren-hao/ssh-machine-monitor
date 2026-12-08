@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
if errorlevel 1 exit /b 1
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed --distpath dist/release --name MachineMonitor-v0.8.4 monitor.pyw
if errorlevel 1 exit /b 1
echo Built dist\release\MachineMonitor-v0.8.4.exe
