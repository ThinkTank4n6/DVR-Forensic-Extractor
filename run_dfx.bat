@echo off
rem Starts DVR Forensic Extractor in its own window (needs: pip install pywebview).
rem Without pywebview it opens in your web browser instead.
rem Right-click > Run as administrator to read physical drives.
cd /d "%~dp0"
python -m dfx gui
if errorlevel 1 pause
