@echo off
title HexSeal Build
cd /d "%~dp0"
del build-done.txt 2>nul
echo HexSeal wird gebaut (x64 + x86). Das dauert beim ersten Mal 10-20 Minuten...
powershell -NoProfile -ExecutionPolicy Bypass -Command "& { & .\build.ps1 *>&1 | Tee-Object -FilePath build.log; exit $LASTEXITCODE }"
echo.
echo Fertig. Fenster kann geschlossen werden.
pause
