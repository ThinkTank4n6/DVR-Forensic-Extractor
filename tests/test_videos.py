"""Video clip list: probe, thumbnails, times, channel, preview, selection, export, report."""
import csv
import hashlib
import json
import os
import subprocess

import pytest

from dfx import videos
from dfx.carve import Carver, CarveOptions, SignatureLibrary
from dfx.source import open_source
from tests.fixtures import dhav_h264, ffmpeg_ok

pytestmark = pytest.mark.skipif(not ffmpeg_ok(), reason="ffmpeg not installed")


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    t = tmp_path_factory.mktemp("vid")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=320x240:rate=10:duration=4",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", str(t / "a.mp4")], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=10:duration=3",
                    "-c:v", "mpeg4", "-f", "asf", str(t / "b.asf")], check=True)
    dav = dhav_h264(t / "c.dav", channel=3)
    blob = bytearray(os.urandom(70000))
    for p in (t / "a.mp4", t / "b.asf"):
        blob += p.read_bytes() + os.urandom(9000)
    blob += dav + os.urandom(9000)
    (t / "d.img").write_bytes(blob)
    lib = SignatureLibrary(t / "u")
    sigs = [lib.get(i) for i in ("mp4-iso", "asf-wmv", "dahua-dhav")]
    with open_source(str(t / "d.img")) as src:
        Carver(src, sigs, CarveOptions(out_dir=str(t / "run"))).run()
    return t, videos.build_index(t / "run")


def test_every_clip_listed_with_thumbnail_and_hashes(run):
    t, idx = run
    items = {e["signature_id"]: e for e in idx["items"]}
    assert set(items) == {"mp4-iso", "asf-wmv", "dahua-dhav"}
    for e in items.values():
        assert e["thumb"] and (t / "run" / e["thumb"]).stat().st_size > 500, e
        data = (t / "run" / e["file"]).read_bytes()
        assert e["sha256"] == hashlib.sha256(data).hexdigest()
        assert e["sha1"] == hashlib.sha1(data).hexdigest() and e["md5"] == hashlib.md5(data).hexdigest()


def test_dahua_clip_has_device_times_channel_and_decodes(run):
    _, idx = run
    e = next(x for x in idx["items"] if x["signature_id"] == "dahua-dhav")
    assert e["channel"] == "3"
    assert e["times"][0]["value"] == "2026-11-27 21:30:00 to 2026-11-27 21:30:02"
    assert e["probe"]["video_codec"] == "h264" and e["probe"]["width"] == 320


def test_preview_original_when_playable_else_reencoded(run):
    t, idx = run
    mp4 = next(x for x in idx["items"] if x["signature_id"] == "mp4-iso")
    p, derived = videos.preview(t / "run", mp4["item_no"])
    assert not derived and p == t / "run" / mp4["file"]
    for sid in ("asf-wmv", "dahua-dhav"):
        e = next(x for x in idx["items"] if x["signature_id"] == sid)
        p, derived = videos.preview(t / "run", e["item_no"])
        assert derived and p.parent.name == "previews"
        r = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=codec_name",
                            "-of", "csv=p=0", str(p)], capture_output=True, text=True)
        assert r.stdout.strip() in ("h264", "vp9")
    # originals never touched
    assert all(hashlib.sha256((t / "run" / e["file"]).read_bytes()).hexdigest() == e["sha256"] for e in idx["items"])


def test_selection_persists(run):
    t, idx = run
    assert videos.save_selection(t / "run", [3, 1, 1]) == [1, 3]
    assert videos.load_selection(t / "run") == [1, 3]


def test_export_copies_originals_verified_with_manifest_and_report(run, tmp_path):
    t, idx = run
    r = videos.export(t / "run", [1, 3], str(tmp_path), case={"case_number": "C-1", "examiner": "Det. T"})
    assert r["count"] == 2 and r["verified"]
    out = tmp_path / os.path.basename(r["folder"])
    rows = list(csv.DictReader(open(out / "manifest.csv", encoding="utf-8")))
    for row in rows:
        assert hashlib.sha256((out / row["file"]).read_bytes()).hexdigest() == row["sha256"]
        assert row["copy_verified"] == "yes"
    rep = (out / "export_report.html").read_text()
    assert "data:image/jpeg;base64," in rep and "SHA-1" in rep and "C-1" in rep


def test_dry_run_items_are_listed_but_not_playable(tmp_path):
    from tests.fixtures import build_image
    info = build_image(tmp_path / "img")
    with open_source(str(info["image"])) as src:
        Carver(src, [SignatureLibrary(tmp_path / "u").get("avi-riff")],
               CarveOptions(out_dir=str(tmp_path / "run"), dry_run=True)).run()
    idx = videos.build_index(tmp_path / "run")
    assert idx["items"] and "dry run" in idx["items"][0]["error"]
    with pytest.raises(ValueError, match="dry run"):
        videos.export(tmp_path / "run", [idx["items"][0]["item_no"]], str(tmp_path))
