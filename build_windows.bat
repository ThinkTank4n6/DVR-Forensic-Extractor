@echo off
rem Builds the two Windows programs with PyInstaller:
rem   DFX.exe      the desktop program (its own window; no console)
rem   DFX-cli.exe  the command-line program (doctor, carve, hash, gui --browser ...)
rem Needs: pip install pyinstaller pywebview
rem The vendored modules are both data (for the SHA-256 check in "doctor") and
rem analyzed imports (--hidden-import), so their stdlib needs (bz2, lzma...) are bundled.
cd /d "%~dp0"
set COMMON=--noconfirm --onefile --icon packaging\dfx.ico ^
  --add-data "dfx\web;dfx\web" --add-data "dfx\carve\signatures;dfx\carve\signatures" ^
  --add-data "dfx\vendor;dfx\vendor" --add-data "VERSION;." --add-data "validations;validations" ^
  --paths "dfx\vendor" --hidden-import ewfprobe --hidden-import mediacarve ^
  --hidden-import tkinter --hidden-import tkinter.filedialog

python -m PyInstaller %COMMON% --windowed --name DFX ^
  --collect-all webview dfx_launcher.py || exit /b 1
python -m PyInstaller %COMMON% --console --name DFX-cli dfx_launcher.py || exit /b 1
