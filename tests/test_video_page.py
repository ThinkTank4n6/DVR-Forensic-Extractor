"""Videos page server side: build job, selection (audited), playback with HTTP Range, export, report."""
import hashlib
import http.client
import json
import os
import socket
import subprocess
import threading
import time

import pytest

from dfx import audit, videos
from tests.fixtures import dhav_h264, ffmpeg_ok

pytestmark = pytest.mark.skipif(not ffmpeg_ok(), reason="ffmpeg not installed")


def _ff(*a):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *a], check=True)


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path / "app"))
    _ff("-f", "lavfi", "-i", "testsrc=size=320x240:rate=10:duration=4", "-c:v", "libx264", "-pix_fmt", "yuv420p",
        str(tmp_path / "a.mp4"))
    _ff("-f", "lavfi", "-i", "testsrc2=size=320x240:rate=10:duration=3", "-c:v", "mpeg4", "-f", "asf",
        str(tmp_path / "b.asf"))
    _ff("-f", "lavfi", "-i", "testsrc=size=320x240:rate=10:duration=2", "-f", "lavfi", "-i", "sine=duration=2",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "pcm_alaw", "-shortest", str(tmp_path / "g711.mov"))
    blob = bytearray(os.urandom(70000))
    for p in ("a.mp4", "b.asf"):
        blob += (tmp_path / p).read_bytes() + os.urandom(9000)
    blob += dhav_h264(tmp_path / "c.dav", channel=5) + os.urandom(9000)
    (tmp_path / "d.img").write_bytes(blob)
    from dfx.server import App
    app = App()
    app.open_case({"folder": str(tmp_path / "case"), "examiner": "Det. T", "case_number": "V-1"})
    app.set_source(str(tmp_path / "d.img"))
    run = app.start_carve({"signature_ids": ["mp4-iso", "asf-wmv", "dahua-dhav"]})
    _wait(app)
    return app, tmp_path, run


def _wait(app):
    while app.job["running"]:
        time.sleep(0.05)
    assert app.job["error"] is None, app.job["error"]


def _build(app, run):
    app.start_videos(run)
    _wait(app)
    return app.videos_state(run)


def test_build_list_and_report_section(case):
    app, t, run = case
    st = _build(app, run)
    items = st["index"]["items"]
    assert len(items) == 3 and all(e["thumb"] for e in items)
    dh = next(e for e in items if e["signature_id"] == "dahua-dhav")
    assert dh["channel"] == "5" and dh["times"][0]["label"] == "Recorded (device clock)"
    rep = (t / "case" / "runs" / run / "report.html").read_text(encoding="utf-8")
    assert "Video clips (3; 0 selected" in rep and "data:image/jpeg;base64," in rep
    for e in items:
        assert e["md5"] in rep and e["sha1"] in rep and e["sha256"] in rep


def test_selection_is_validated_logged_and_reported(case):
    app, t, run = case
    items = [e["item_no"] for e in _build(app, run)["index"]["items"]]
    assert app.video_select({"run": run, "selected": items[:2]}) == sorted(items[:2])
    with pytest.raises(ValueError, match="not in the clip list"):
        app.video_select({"run": run, "selected": [999]})
    app.video_select({"run": run, "selected": items[1:2]})
    log = (t / "case" / "case_log.txt").read_text()
    assert f"unselected [{items[0]}]" in log
    from dfx.report import build_report
    build_report(t / "case" / "runs" / run, app.case)
    rep = (t / "case" / "runs" / run / "report.html").read_text(encoding="utf-8")
    assert "1 selected by the examiner" in rep and "Selected clips" in rep
    assert audit.verify(t / "case")["ok"]


def test_dry_run_is_refused(case):
    app, t, run = case
    dry = app.start_carve({"signature_ids": ["mp4-iso"], "dry_run": True})
    _wait(app)
    with pytest.raises(ValueError, match="dry run"):
        app.start_videos(dry)


def test_playback_original_vs_preview_and_range_requests(case):
    app, t, run = case
    items = {e["signature_id"]: e for e in _build(app, run)["index"]["items"]}
    mp4 = app.video_prepare({"run": run, "item": items["mp4-iso"]["item_no"]})
    asf = app.video_prepare({"run": run, "item": items["asf-wmv"]["item_no"]})
    assert mp4["derivative"] is False and asf["derivative"] is True
    from dfx.server import make_handler, ExclusiveServer
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    httpd = ExclusiveServer(("127.0.0.1", port), make_handler(app, port))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        orig = (t / "case" / "runs" / run / items["mp4-iso"]["file"]).read_bytes()
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", mp4["url"], headers={"Host": f"127.0.0.1:{port}", "Range": "bytes=100-199"})
        r = c.getresponse()
        body = r.read()
        assert r.status == 206 and body == orig[100:200]
        assert r.getheader("Content-Range") == f"bytes 100-199/{len(orig)}"
        c.request("GET", mp4["url"], headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        assert r.status == 200 and hashlib.sha256(r.read()).hexdigest() == items["mp4-iso"]["sha256"]
        c.request("GET", mp4["url"], headers={"Host": f"127.0.0.1:{port}", "Range": f"bytes={len(orig) + 5}-"})
        r = c.getresponse()
        r.read()
        assert r.status == 416
        c.request("GET", f"/videos/{run}/thumb/{items['asf-wmv']['item_no']}", headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        assert r.status == 200 and r.read()[:2] == b"\xff\xd8"
        c.request("GET", f"/videos/..%2F..%2Fcase.json/thumb/1", headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        r.read()
        assert r.status in (400, 404)
    finally:
        httpd.shutdown()
        httpd.server_close()
    # the original carved file is untouched by preview making
    assert hashlib.sha256((t / "case" / "runs" / run / items["asf-wmv"]["file"]).read_bytes()).hexdigest() \
        == items["asf-wmv"]["sha256"]


def test_g711_audio_mp4_gets_a_preview_copy(case):
    _, t, _ = case
    assert videos.probe(t / "g711.mov")["browser_playable"] is False
    assert videos.probe(t / "a.mp4")["browser_playable"] is True


def test_export_job_verifies_and_registers_report(case):
    app, t, run = case
    items = [e["item_no"] for e in _build(app, run)["index"]["items"]]
    (t / "out").mkdir()
    app.start_video_export({"run": run, "items": items[:2], "folder": str(t / "out")})
    _wait(app)
    r = app.job["result"]
    assert r["verified"] and r["count"] == 2 and app.exports[r["export_id"]].exists()
    rep = app.exports[r["export_id"]].read_text(encoding="utf-8")
    assert "Case audit log" in rep and "Verified when written" in rep
    with open(os.path.join(r["folder"], "manifest.csv"), encoding="utf-8") as f:
        assert f.read().count("yes") == 2
    assert "Export report" in (t / "case" / "case_log.txt").read_text()


def test_parallel_preview_requests_make_one_good_copy(case):
    app, t, run = case
    items = {e["signature_id"]: e for e in _build(app, run)["index"]["items"]}
    n = items["asf-wmv"]["item_no"]
    res, errs = [], []

    def go():
        try:
            res.append(app.video_prepare({"run": run, "item": n}))
        except Exception as e:  # noqa: BLE001
            errs.append(e)
    ts = [threading.Thread(target=go) for _ in range(6)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    assert not errs and len(res) == 6
    p = t / "case" / "runs" / run / "previews" / res[0]["file"]
    assert videos.probe(p)["video_codec"] == "h264"
    assert not list((t / "case" / "runs" / run / "previews").glob("*.part.*"))


def test_large_lists_keep_thumbnails_to_selected(case, monkeypatch):
    app, t, run = case
    items = [e["item_no"] for e in _build(app, run)["index"]["items"]]
    app.video_select({"run": run, "selected": items[:1]})
    from dfx import report
    monkeypatch.setattr(report, "THUMBS_IN_REPORT", 2)
    report.build_report(t / "case" / "runs" / run, app.case)
    rep = (t / "case" / "runs" / run / "report.html").read_text(encoding="utf-8")
    assert rep.count("data:image/jpeg;base64,") == 1 and "thumbnails are shown for the selected clips only" in rep
