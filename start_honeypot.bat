@echo off
cd /d "O:\internship-projects\honeypot"
echo Starting Honeypot Services...
echo Backdoor Credentials: root / S3nt1n3l@2026!
echo.
"venv\Scripts\python.exe" -m honeypot start
pause
