"""DFX as a desktop program: its own window (pywebview / Microsoft Edge WebView2),
no browser, no address bar.

The local server still runs behind the window - only this program's window talks
to it, on 127.0.0.1 - and it stops when the window is closed. If DFX is already
running, a new window opens onto the running copy instead of starting a second.

Native features the page uses through `window.pywebview.api`:
  pick(mode, title)          Windows Open / Choose-folder dialogs
  open_window(path, title)   reports, manual, previews in their own windows
  save_text(name, text)      Save As dialog (signature export)
"""
from __future__ import annotations

import json
import os
import sys
import threading
import traceback
import urllib.request
from pathlib import Path

from . import APP_NAME, DEFAULT_PORT, __version__


def _log_path() -> Path:
    from .server import config_dir
    return config_dir() / "dfx.log"


def _fatal(msg: str) -> None:
    """A windowed program has no console: log the error and show a message box."""
    try:
        with open(_log_path(), "a", encoding="utf-8") as f:
            f.write(msg + "\n")
    except OSError:
        pass
    if sys.platform.startswith("win"):
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, msg[:1500], APP_NAME, 0x10)
            return
        except Exception:  # noqa: BLE001
            pass
    print(msg, file=sys.stderr)


def _running_dfx(url: str):
    """None if no DFX answers at url, else its mode ("desktop" or "browser")."""
    try:
        with urllib.request.urlopen(url + "api/state", timeout=2) as r:
            st = json.loads(r.read().decode())
    except Exception:  # noqa: BLE001
        return None
    return st.get("mode", "browser") if st.get("app") == APP_NAME else None


def _attach_streams_to_log() -> None:
    """A --windowed exe has sys.stdout/stderr = None: send stray output to dfx.log
    instead of losing it (or failing on .write)."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        f = open(_log_path(), "a", encoding="utf-8", buffering=1)
    except OSError:
        f = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = f
    if sys.stderr is None:
        sys.stderr = f


def _dialog_kind(webview, mode: str):
    fd = getattr(webview, "FileDialog", None)          # pywebview 5+
    if fd is not None:
        return fd.FOLDER if mode == "folder" else fd.OPEN
    return webview.FOLDER_DIALOG if mode == "folder" else webview.OPEN_DIALOG


def _save_kind(webview):
    fd = getattr(webview, "FileDialog", None)
    return fd.SAVE if fd is not None else webview.SAVE_DIALOG


class DesktopApi:
    """Methods the page can call as window.pywebview.api.<name>(...)."""

    def __init__(self, webview, base_url: str):
        self._webview = webview
        self._base = base_url.rstrip("/")
        self._window = None          # private: pywebview exposes public attributes to the page

    def pick(self, mode: str = "file", title: str = ""):
        mode = mode if mode in ("file", "files", "folder") else "file"
        res = self._window.create_file_dialog(_dialog_kind(self._webview, mode), allow_multiple=(mode == "files"))
        if not res:
            return []
        if isinstance(res, str):
            res = [res]
        return [str(Path(p)) for p in res]

    def open_window(self, path: str, title: str = ""):
        if not str(path).startswith("/"):
            raise ValueError("only DFX pages can be opened")
        self._webview.create_window(title or APP_NAME, self._base + path, width=1200, height=850)
        return True

    def save_text(self, suggested_name: str, text: str):
        res = self._window.create_file_dialog(_save_kind(self._webview), save_filename=suggested_name)
        if not res:
            return ""
        target = res if isinstance(res, str) else res[0]
        Path(target).write_text(text, encoding="utf-8")
        return str(target)


def run_desktop(port: int = DEFAULT_PORT, webview=None) -> int:
    """Open DFX in its own window. Returns a process exit code."""
    _attach_streams_to_log()
    if webview is None:
        try:
            import webview  # type: ignore[no-redef]
        except ImportError:
            print("pywebview is not installed: opening DFX in your browser instead "
                  "(pip install pywebview for the desktop window).")
            from .server import serve
            return serve(port=port, open_browser=True) or 0
    from .server import make_server, config_dir
    url = f"http://127.0.0.1:{port}/"
    httpd = None
    try:
        httpd, app = make_server(port)
        app.mode = "desktop"
    except OSError:
        running = _running_dfx(url)
        if running is None:
            _fatal(f"{APP_NAME} could not start: port {port} is used by another program.\n"
                   f"Close that program, or run DFX-cli.exe gui --port {port + 2}")
            return 1
        if running == "desktop":
            # Its server stops when ITS window closes, which would strand a second window.
            _fatal(f"{APP_NAME} is already open. Use the open DFX window "
                   "(check the taskbar), or close it before starting DFX again.")
            return 0
        # A DFX-cli browser-mode copy is running (its console keeps it alive): open a window onto it
    if httpd is not None:
        threading.Thread(target=httpd.serve_forever, name="dfx-server", daemon=True).start()
    api = DesktopApi(webview, url)
    try:
        api._window = webview.create_window(f"{APP_NAME} {__version__}", url, width=1440, height=900,
                                           min_size=(1000, 620), js_api=api)
        storage = config_dir() / "webview"
        storage.mkdir(parents=True, exist_ok=True)
        webview.start(private_mode=False, storage_path=str(storage))   # returns when the last window closes
    except Exception:  # noqa: BLE001
        _fatal(f"{APP_NAME} window could not open:\n{traceback.format_exc()}\n"
               "The Microsoft Edge WebView2 Runtime may be missing; run DFX-cli.exe gui --browser instead.")
        return 1
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
    return 0
