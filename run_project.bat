@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

set "REBUILD_FRONTEND=0"
set "OPEN_BROWSER=1"

:parse_args
if "%~1"=="" goto after_args
if /I "%~1"=="--rebuild" set "REBUILD_FRONTEND=1"
if /I "%~1"=="--no-browser" set "OPEN_BROWSER=0"
shift
goto parse_args
:after_args

echo =====================================================================
echo  STRIVE Secure Forensics ^& Data Sanitization - Sandbox Launcher
echo  Localhost Only (127.0.0.1:5000) ^| Unprivileged Mode
echo =====================================================================

rem 1. Verify Python is installed
where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not on PATH. Install Python 3.11+ and retry.
    exit /b 1
)
for /f "delims=" %%V in ('python --version 2^>^&1') do echo [OK] %%V

rem 2. Verify Node.js and npm are installed
where node >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Node.js is not installed or not on PATH. Install Node.js 20+ and retry.
    exit /b 1
)
for /f "delims=" %%V in ('node --version 2^>^&1') do echo [OK] Node.js %%V

where npm >nul 2>&1
if errorlevel 1 (
    echo [ERROR] npm is not installed or not on PATH.
    exit /b 1
)
for /f "delims=" %%V in ('call npm --version 2^>^&1') do echo [OK] npm %%V

rem 3-4. Create backend/.venv if missing
if not exist "backend\.venv\Scripts\python.exe" (
    echo [SETUP] Creating Python virtual environment in backend\.venv...
    python -m venv "backend\.venv"
    if errorlevel 1 (
        echo [ERROR] Failed to create backend\.venv.
        exit /b 1
    )
)

rem 5. Install backend requirements if Flask or ReportLab are missing
"backend\.venv\Scripts\python.exe" -c "import flask, reportlab, pytest" >nul 2>&1
if errorlevel 1 (
    echo [SETUP] Installing Python backend requirements...
    "backend\.venv\Scripts\python.exe" -m pip install -r "backend\requirements.txt"
    if errorlevel 1 (
        echo [ERROR] Failed to install Python dependencies from backend\requirements.txt.
        exit /b 1
    )
) else (
    echo [OK] Python backend dependencies verified.
)

rem 6. Install frontend dependencies if node_modules is missing
if not exist "node_modules" (
    echo [SETUP] Installing frontend npm dependencies...
    call npm install
    if errorlevel 1 (
        echo [ERROR] npm install failed.
        exit /b 1
    )
) else (
    echo [OK] Frontend node_modules present.
)

rem 7. Build React production bundle if dist/index.html is missing or --rebuild requested
if not exist "dist\index.html" set "REBUILD_FRONTEND=1"
if "%REBUILD_FRONTEND%"=="1" (
    echo [BUILD] Building React production bundle into dist\...
    call npm run build
    if errorlevel 1 (
        echo [ERROR] Frontend build ^(npm run build^) failed.
        exit /b 1
    )
) else (
    echo [OK] Production frontend build ^(dist\index.html^) ready.
)

if not exist "logs" mkdir "logs"

rem 8. Check if Flask is already running or if port 5000 is occupied
"backend\.venv\Scripts\python.exe" "backend\healthcheck.py" --check >nul 2>&1
set "PORT_STATUS=%ERRORLEVEL%"

if "%PORT_STATUS%"=="2" (
    echo [INFO] STRIVE Forensics backend is already running on http://127.0.0.1:5000.
    goto launch_browser
)
if "%PORT_STATUS%"=="3" (
    echo [ERROR] Port 127.0.0.1:5000 is already occupied by another application.
    echo         Stop the conflicting service and re-run run_project.bat.
    exit /b 1
)

rem 9. Start Flask bound strictly to 127.0.0.1:5000 serving dist/
echo [START] Starting Flask server on http://127.0.0.1:5000...
powershell -NoProfile -Command "Start-Process -FilePath '%CD%\backend\.venv\Scripts\python.exe' -ArgumentList 'backend\app.py' -WorkingDirectory '%CD%' -RedirectStandardOutput '%CD%\logs\flask_server.log' -RedirectStandardError '%CD%\logs\flask_server_err.log' -WindowStyle Hidden"
if errorlevel 1 (
    echo [ERROR] Failed to launch Flask process. Check logs\flask_server_err.log.
    exit /b 1
)

rem Wait up to 15 seconds for Flask /api/health
"backend\.venv\Scripts\python.exe" "backend\healthcheck.py" --wait >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Flask did not become healthy within 15 seconds.
    echo         Inspect logs\flask_server.log and logs\flask_server_err.log.
    exit /b 1
)

echo [OK] Flask production server is live at http://127.0.0.1:5000
echo [OK] Logs: logs\flask_server.log and logs\flask_server_err.log

:launch_browser
if "%OPEN_BROWSER%"=="0" (
    echo [INFO] --no-browser specified; skipping browser launch.
    exit /b 0
)

set "EDGE_EXE="
if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" set "EDGE_EXE=%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
if not defined EDGE_EXE if exist "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" set "EDGE_EXE=%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"

if defined EDGE_EXE (
    echo [OPEN] Launching Microsoft Edge App Mode at http://127.0.0.1:5000...
    start "" "%EDGE_EXE%" --app=http://127.0.0.1:5000
) else (
    echo [OPEN] Opening default browser at http://127.0.0.1:5000...
    start "" "http://127.0.0.1:5000"
)

exit /b 0
