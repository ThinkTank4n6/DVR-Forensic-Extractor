"""Desktop window (pywebview), tested with a stand-in pywebview: the real window can only
open on Windows with a display."""
import json
import socket
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dfx import desktop


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class FakeWindow:
    def __init__(self, dialog_result=None):
        self.dialog_result = dialog_result
        self.dialogs = []

    def create_file_dialog(self, kind, **kw):
        self.dialogs.append((kind, kw))
        return self.dialog_result


class FakeWebview:
    """Records calls; 'start' runs a check while the window is 'open', then returns (window closed)."""
    class FileDialog:
        OPEN, FOLDER, SAVE = 10, 20, 30

    def __init__(self, during_start=None):
        self.windows, self.started, self.during_start = [], None, during_start

    def create_window(self, title, url, **kw):
        self.windows.append({"title": title, "url": url, **kw})
        return FakeWindow()

    def start(self, **kw):
        self.started = kw
        if self.during_start:
            self.during_start()


def test_window_opens_on_running_server_and_server_stops_after(monkeypatch, tmp_path):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    port = _free_port()
    seen = {}

    def while_open():   # the server must answer while the window is open
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=3) as r:
            seen["state"] = json.loads(r.read())
    wv = FakeWebview(during_start=while_open)
    assert desktop.run_desktop(port=port, webview=wv) == 0
    assert seen["state"]["app"] == "DVR Forensic Extractor"
    w = wv.windows[0]
    assert w["url"] == f"http://127.0.0.1:{port}/" and w["title"].startswith("DVR Forensic Extractor")
    assert isinstance(w["js_api"], desktop.DesktopApi) and w["min_size"] == (1000, 620)
    assert wv.started["private_mode"] is False                     # remembers the log panel etc.
    with pytest.raises(OSError):                                     # stopped when the window closed
        urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=1)


def test_second_desktop_start_is_refused_not_stranded(monkeypatch, tmp_path):
    """Closing the first window stops its server; a second window attached to it would break."""
    monkeypatch.setenv("APPDATA", str(tmp_path))
    port, msgs = _free_port(), []
    monkeypatch.setattr(desktop, "_fatal", msgs.append)
    second = {}

    def while_open():
        wv2 = FakeWebview()
        second["rc"] = desktop.run_desktop(port=port, webview=wv2)
        second["windows"] = wv2.windows
    assert desktop.run_desktop(port=port, webview=FakeWebview(during_start=while_open)) == 0
    assert second == {"rc": 0, "windows": []} and "already open" in msgs[0]


def test_windowed_exe_streams_go_to_log(monkeypatch, tmp_path):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(desktop.sys, "stdout", None)
    monkeypatch.setattr(desktop.sys, "stderr", None)
    desktop._attach_streams_to_log()
    print("stray output", file=desktop.sys.stderr)
    desktop.sys.stderr.flush()
    desktop.sys.stderr.close()   # Windows can't delete tmp_path while the log is open
    assert "stray output" in desktop._log_path().read_text(encoding="utf-8")


def test_second_start_reuses_running_browser_mode_dfx(monkeypatch, tmp_path):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    from dfx.server import make_server
    port = _free_port()
    httpd, _ = make_server(port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        wv = FakeWebview()
        assert desktop.run_desktop(port=port, webview=wv) == 0
        assert wv.windows[0]["url"] == f"http://127.0.0.1:{port}/"
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=3) as r:  # first copy untouched
            assert json.loads(r.read())["app"] == "DVR Forensic Extractor"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_port_taken_by_another_program_is_reported(monkeypatch, tmp_path):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    port = _free_port()

    class Other(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"not dfx")

        def log_message(self, *a):
            pass
    other = HTTPServer(("127.0.0.1", port), Other)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    msgs = []
    monkeypatch.setattr(desktop, "_fatal", msgs.append)
    try:
        wv = FakeWebview()
        assert desktop.run_desktop(port=port, webview=wv) == 1
        assert not wv.windows and "used by another program" in msgs[0]
    finally:
        other.shutdown()
        other.server_close()


def test_api_dialogs_and_windows(tmp_path):
    wv = FakeWebview()
    api = desktop.DesktopApi(wv, "http://127.0.0.1:8788/")
    api._window = FakeWindow(dialog_result=(str(tmp_path / "a.E01"), str(tmp_path / "b.E01")))
    assert api.pick("files") == [str(tmp_path / "a.E01"), str(tmp_path / "b.E01")]
    assert api._window.dialogs[-1] == (FakeWebview.FileDialog.OPEN, {"allow_multiple": True})
    api._window.dialog_result = None
    assert api.pick("folder") == [] and api._window.dialogs[-1][0] == FakeWebview.FileDialog.FOLDER
    api.open_window("/manual", "Manual")
    assert wv.windows[-1]["url"] == "http://127.0.0.1:8788/manual"
    with pytest.raises(ValueError):
        api.open_window("https://example.com/")                  # only DFX's own pages
    api._window.dialog_result = str(tmp_path / "sigs.json")
    assert api.save_text("sigs.json", '{"a":1}') == str(tmp_path / "sigs.json")
    assert (tmp_path / "sigs.json").read_text() == '{"a":1}'


def test_old_pywebview_constants_still_work():
    class Old:
        OPEN_DIALOG, FOLDER_DIALOG, SAVE_DIALOG = 1, 2, 3
    assert desktop._dialog_kind(Old, "folder") == 2 and desktop._dialog_kind(Old, "file") == 1
    assert desktop._save_kind(Old) == 3


def test_port_cannot_be_shared(tmp_path, monkeypatch):
    """A second server on a port in use must fail (Windows SO_REUSEADDR would allow it)."""
    monkeypatch.setenv("APPDATA", str(tmp_path))
    from dfx.server import make_server
    port = _free_port()
    httpd, _ = make_server(port)
    try:
        with pytest.raises(OSError):
            make_server(port)
    finally:
        httpd.server_close()
