"""Video clip list for a carve run: probe, thumbnail, times, channel, preview, export.

Everything here works on the ORIGINAL carved files in the run folder and never
changes them. Two kinds of derivative file are made, and are always labeled so:

  thumbs/<item>.jpg     one still frame, for the list and the report
  previews/<item>.mp4   a re-encoded copy for playing in the browser, made only
                        when the original isn't browser-playable (DVR formats,
                        ASF, AVI, MPEG-4 Part 2 ...). It is NOT evidence: hashes
                        shown and exported are always the original's.

ffmpeg / ffprobe are found on PATH (or in the folder named by DFX_FFMPEG).
Their version is recorded with the index, since it made the derivatives.
"""
from __future__ import annotations

import base64
import csv
import datetime as _dt
import hashlib
import html
import json
import os
import shutil
import subprocess
from pathlib import Path

from .fsutil import replace_retry

THUMB_WIDTH = 320
INDEX_FILE = "videos.json"
SELECTION_FILE = "selection.json"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_tools_cache: dict | None = None


def _utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ----------------------------------------------------------------------- tools
def tools(refresh: bool = False) -> dict:
    """{ffmpeg, ffprobe, version, dhav, h264, vp9} - what this machine can do."""
    global _tools_cache
    if _tools_cache is not None and not refresh:
        return _tools_cache
    d = os.environ.get("DFX_FFMPEG", "")
    ff = (shutil.which("ffmpeg", path=d) if d else None) or shutil.which("ffmpeg")
    fp = (shutil.which("ffprobe", path=d) if d else None) or shutil.which("ffprobe")
    out = {"ffmpeg": ff or "", "ffprobe": fp or "", "version": "", "dhav": False, "h264": False, "vp9": False}
    if ff:
        try:
            v = subprocess.run([ff, "-hide_banner", "-version"], capture_output=True, text=True, timeout=20,
                               creationflags=_NO_WINDOW).stdout.splitlines()
            out["version"] = v[0] if v else ""
            dem = subprocess.run([ff, "-hide_banner", "-demuxers"], capture_output=True, text=True, timeout=20,
                                 creationflags=_NO_WINDOW).stdout
            enc = subprocess.run([ff, "-hide_banner", "-encoders"], capture_output=True, text=True, timeout=20,
                                 creationflags=_NO_WINDOW).stdout
            out["dhav"] = any(line.split()[1:2] == ["dhav"] for line in dem.splitlines() if line.strip())
            out["h264"] = " libx264 " in enc
            out["vp9"] = " libvpx-vp9 " in enc
        except (OSError, subprocess.SubprocessError):
            pass
    _tools_cache = out
    return out


def _input_args(path: Path) -> list[str]:
    """Container hint for formats ffmpeg can't always sniff from a carved file."""
    ext = path.suffix.lower().lstrip(".")
    if ext == "dav" and tools()["dhav"]:
        return ["-f", "dhav"]
    if ext == "hik":
        return ["-f", "mpeg"]               # IMKH header + MPEG program stream
    return []


def probe(path: Path) -> dict:
    t = tools()
    if not t["ffprobe"]:
        return {"error": "ffprobe not found"}
    cmd = [t["ffprobe"], "-v", "error", *_input_args(path), "-show_format", "-show_streams", "-of", "json", str(path)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as e:
        return {"error": str(e)}
    try:
        j = json.loads(r.stdout or "{}")
    except ValueError:
        j = {}
    fmt = j.get("format") or {}
    vids = [s for s in j.get("streams", []) if s.get("codec_type") == "video"]
    auds = [s for s in j.get("streams", []) if s.get("codec_type") == "audio"]
    if not vids:
        return {"error": (r.stderr.strip().splitlines() or ["no video stream found"])[-1][:300],
                "format": fmt.get("format_name", "")}
    v = vids[0]
    try:
        num, den = (v.get("avg_frame_rate") or "0/1").split("/")
        fps = round(float(num) / float(den), 2) if float(den) else 0
    except (ValueError, ZeroDivisionError):
        fps = 0
    dur = fmt.get("duration") or v.get("duration")
    tags = {**(fmt.get("tags") or {}), **(v.get("tags") or {})}
    names = fmt.get("format_name", "")
    return {"format": names, "video_codec": v.get("codec_name", ""), "width": v.get("width"),
            "height": v.get("height"), "fps": fps, "pix_fmt": v.get("pix_fmt", ""),
            "duration_s": round(float(dur), 3) if dur not in (None, "N/A") else None,
            "audio_codec": auds[0].get("codec_name", "") if auds else "",
            "creation_time": tags.get("creation_time", ""),
            # the DFX window (Edge WebView2) plays H.264 MP4 with AAC/MP3 audio; DVR exports often carry
            # G.711 (pcm_alaw/pcm_mulaw) or ADPCM audio, which it can't play: those get a preview copy
            "browser_playable": ("mp4" in names or "mov" in names) and v.get("codec_name") == "h264"
                                and v.get("pix_fmt") in ("yuv420p", "yuvj420p")
                                and (not auds or auds[0].get("codec_name") in ("aac", "mp3"))}


def thumbnail(path: Path, out: Path, duration: float | None) -> str:
    """One still frame as JPEG. Returns '' or an error."""
    t = tools()
    if not t["ffmpeg"]:
        return "ffmpeg not found"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".part.jpg")
    seeks = [min(1.0, (duration or 0) / 2)] if duration else [1.0]
    seeks.append(0.0)
    err = ""
    for ss in seeks:
        cmd = [t["ffmpeg"], "-hide_banner", "-loglevel", "error", "-y", *_input_args(path), "-i", str(path),
               "-ss", f"{ss:.3f}", "-frames:v", "1", "-vf", f"scale={THUMB_WIDTH}:-2", "-q:v", "4", str(tmp)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, creationflags=_NO_WINDOW)
        except (OSError, subprocess.SubprocessError) as e:
            err = str(e)
            continue
        if r.returncode == 0 and tmp.exists() and tmp.stat().st_size > 0:
            replace_retry(tmp, out)
            return ""
        err = (r.stderr.strip().splitlines() or ["no frame could be decoded"])[-1][:300]
    if tmp.exists():
        tmp.unlink()
    return err


# ----------------------------------------------------------------------- index
def _read_items(run: Path) -> list[dict]:
    p = run / "carve_log.csv"
    if not p.exists():
        return []
    with open(p, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _asf_created(notes: str) -> str:
    i = notes.find("created ")
    return notes[i + 8:i + 31].strip().rstrip(";") if i >= 0 else ""


def build_index(run_dir: str | Path, log=None, progress=None, cancel=None) -> dict:
    """Probe and thumbnail every carved item; write videos.json."""
    log = log or (lambda m: None)
    run = Path(run_dir)
    sess = json.loads((run / "carve_session.json").read_text(encoding="utf-8"))
    clock = sess.get("clock")
    t = tools()
    rows = _read_items(run)
    out = []
    for n, r in enumerate(rows, 1):
        if cancel and cancel():
            raise InterruptedError("video list canceled")
        if progress:
            progress(stage="building video list", done=n, total=len(rows))
        item_no = int(r["item_no"])
        e = {"item_no": item_no, "signature_id": r["signature_id"], "signature_name": r["signature_name"],
             "offset": int(r["start"]), "length": int(r["length"]), "bounded": r.get("bounded", ""),
             "status": r["status"], "file": r["file"], "md5": r["md5"], "sha1": r.get("sha1", ""),
             "sha256": r["sha256"], "channel": r.get("channels", ""), "notes": r["notes"],
             "times": [], "thumb": "", "probe": {}, "error": ""}
        if r.get("first_time"):
            e["times"].append({"label": "Recorded (device clock)", "value": r["first_time"] +
                               (f" to {r['last_time']}" if r.get("last_time") and r["last_time"] != r["first_time"] else ""),
                               "source": "frame headers"})
            if clock:
                try:
                    from .clock import convert
                    a = convert(clock, r["first_time"], "dvr_to_actual")["actual_time"]
                    b = convert(clock, r["last_time"] or r["first_time"], "dvr_to_actual")["actual_time"]
                    e["times"].append({"label": "Actual (clock offset applied)",
                                       "value": a + (f" to {b}" if b != a else ""),
                                       "source": f"DVR '{clock.get('name', '')}' measurements"})
                except Exception as ex:  # noqa: BLE001
                    e["times"].append({"label": "Actual", "value": f"not converted: {ex}", "source": ""})
        if not r["file"]:
            e["error"] = "not carved (dry run) - run a full carve to list and play this item"
            out.append(e)
            continue
        path = run / r["file"]
        if not path.exists():
            e["error"] = "carved file is missing from the run folder"
            out.append(e)
            continue
        pr = probe(path)
        e["probe"] = pr
        if pr.get("error"):
            e["error"] = "can't be decoded: " + pr["error"]
        if pr.get("creation_time"):
            e["times"].append({"label": "File metadata time", "value": pr["creation_time"],
                               "source": "container metadata"})
        elif _asf_created(r["notes"]):
            e["times"].append({"label": "File created (ASF header)", "value": _asf_created(r["notes"]),
                               "source": "ASF File Properties"})
        if pr.get("duration_s") is None and r.get("first_time") and r.get("last_time"):
            try:
                d0 = _dt.datetime.strptime(r["first_time"], "%Y-%m-%d %H:%M:%S")
                d1 = _dt.datetime.strptime(r["last_time"], "%Y-%m-%d %H:%M:%S")
                pr["duration_s"] = (d1 - d0).total_seconds()
            except ValueError:
                pass
        if not pr.get("error"):
            thumb = run / "thumbs" / f"{item_no:06d}.jpg"
            terr = "" if thumb.exists() else thumbnail(path, thumb, pr.get("duration_s"))
            if not terr:
                e["thumb"] = str(thumb.relative_to(run))
            else:
                e["error"] = "no thumbnail: " + terr
        out.append(e)
    idx = {"built": _utc(), "ffmpeg": t["version"] or "not found", "dhav_demuxer": t["dhav"], "items": out}
    tmp = run / (INDEX_FILE + ".tmp")
    tmp.write_text(json.dumps(idx, indent=2), encoding="utf-8")
    replace_retry(tmp, run / INDEX_FILE)
    ok = sum(1 for e in out if e["thumb"])
    log(f"Video list built for {run.name}: {len(out)} item(s), {ok} with thumbnails ({t['version'] or 'no ffmpeg'})")
    return idx


def load_index(run_dir) -> dict | None:
    p = Path(run_dir) / INDEX_FILE
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


# ----------------------------------------------------------------------- preview
import threading as _threading
_preview_locks: dict[str, _threading.Lock] = {}
_preview_guard = _threading.Lock()


def preview(run_dir, item_no: int, log=None) -> tuple[Path, bool]:
    """(path to play, is_derivative). The original if the browser can play it,
    else a cached re-encoded copy in previews/. One conversion per item at a time:
    a second request waits and then uses the finished copy."""
    key = f"{Path(run_dir).resolve()}|{int(item_no)}"
    with _preview_guard:
        lock = _preview_locks.setdefault(key, _threading.Lock())
    with lock:
        return _preview(run_dir, item_no, log)


def _preview(run_dir, item_no: int, log=None) -> tuple[Path, bool]:
    run = Path(run_dir)
    idx = load_index(run) or {}
    e = next((x for x in idx.get("items", []) if x["item_no"] == int(item_no)), None)
    if not e or not e["file"]:
        raise ValueError("item not in the video list (build the list first, from a full carve)")
    src = run / e["file"]
    if e.get("probe", {}).get("browser_playable"):
        return src, False
    t = tools()
    if not t["ffmpeg"]:
        raise ValueError("ffmpeg is needed to make a playable preview")
    ext = "mp4" if t["h264"] else "webm"
    out = run / "previews" / f"{int(item_no):06d}.{ext}"
    if out.exists():
        return out, True
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.stem + ".part." + ext)
    vcodec = (["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p", "-movflags", "+faststart"]
              if t["h264"] else ["-c:v", "libvpx-vp9", "-b:v", "0", "-crf", "34", "-deadline", "realtime"])
    acodec = ["-c:a", "aac", "-b:a", "96k"] if t["h264"] else ["-c:a", "libopus"]
    cmd = [t["ffmpeg"], "-hide_banner", "-loglevel", "error", "-y", *_input_args(src), "-i", str(src),
           "-map", "0:v:0", "-map", "0:a:0?", *vcodec, *acodec, "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2", str(tmp)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, creationflags=_NO_WINDOW)
    if r.returncode != 0 or not tmp.exists():
        if tmp.exists():
            tmp.unlink()
        raise ValueError("preview could not be made: " + ((r.stderr.strip().splitlines() or ["ffmpeg failed"])[-1])[:300])
    replace_retry(tmp, out)
    if log:
        log(f"Preview copy made for item {item_no} ({out.name}, re-encoded for viewing; not evidence)")
    return out, True


# ----------------------------------------------------------------------- selection
def load_selection(run_dir) -> list[int]:
    p = Path(run_dir) / SELECTION_FILE
    if not p.exists():
        return []
    return sorted(int(x) for x in json.loads(p.read_text(encoding="utf-8")).get("selected", []))


def save_selection(run_dir, selected: list[int]) -> list[int]:
    sel = sorted({int(x) for x in selected})
    p = Path(run_dir) / SELECTION_FILE
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"selected": sel, "updated": _utc()}, indent=2), encoding="utf-8")
    replace_retry(tmp, p)
    return sel


# ----------------------------------------------------------------------- export
def _thumb_uri(run: Path, rel: str) -> str:
    if not rel or not (run / rel).exists():
        return ""
    return "data:image/jpeg;base64," + base64.b64encode((run / rel).read_bytes()).decode()


def _h(x) -> str:
    return html.escape(str(x if x is not None else ""))


def clip_rows_html(run: Path, entries: list[dict], selected: set[int] | None = None, thumbs: bool = True) -> str:
    """Table rows shared by the carve report and the export report (thumbnails embedded)."""
    out = []
    for e in entries:
        pr = e.get("probe") or {}
        uri = _thumb_uri(run, e.get("thumb", "")) if thumbs else ""
        img = (f"<img src='{uri}' style='width:160px;border:1px solid #c9d0d8'>" if uri else
               "<span class='sub'>" + ("no thumbnail" if thumbs else "see Videos tab") + "</span>")
        times = "".join(f"<div><b>{_h(t['label'])}:</b> {_h(t['value'])}</div>" for t in e.get("times", [])) or "<span class='sub'>none recorded</span>"
        media = ", ".join(x for x in (
            f"{pr['duration_s']:g} s" if pr.get("duration_s") else "",
            f"{pr.get('width')}x{pr.get('height')}" if pr.get("width") else "",
            pr.get("video_codec", ""), f"{pr['fps']:g} fps" if pr.get("fps") else "") if x)
        sel = "" if selected is None else f"<td>{'Yes' if e['item_no'] in selected else ''}</td>"
        out.append(
            f"<tr><td>{e['item_no']}</td>{sel}<td>{img}</td><td>{times}</td><td>{_h(e.get('channel') or '—')}</td>"
            f"<td>{_h(media)}{('<div class=sub>' + _h(e['error']) + '</div>') if e.get('error') else ''}</td>"
            f"<td class='mono small'>0x{e['offset']:X}<br>{e['length']:,} B ({_h(e.get('bounded'))})<br>{_h(e['signature_id'])}</td>"
            f"<td class='mono small'>MD5 {_h(e['md5'])}<br>SHA-1 {_h(e['sha1'])}<br>SHA-256 {_h(e['sha256'])}</td></tr>")
    return "".join(out)


def export(run_dir, item_nos: list[int], dest_folder: str, case: dict | None = None,
           log=None, progress=None, cancel=None) -> dict:
    """Copy the ORIGINAL carved files of the chosen items, verify each copy's SHA-256,
    and write manifest.csv + export_report.html (thumbnails, times, channel, hashes)."""
    log = log or (lambda m: None)
    run = Path(run_dir)
    idx = load_index(run)
    if not idx:
        raise ValueError("build the video list first")
    want = {int(x) for x in item_nos}
    entries = [e for e in idx["items"] if e["item_no"] in want]
    if not entries:
        raise ValueError("select at least one clip")
    missing = [e["item_no"] for e in entries if not e["file"]]
    if missing:
        raise ValueError(f"item(s) {missing} were not carved (dry run); they can't be exported")
    base = Path(dest_folder)
    if not base.is_dir():
        raise ValueError(f"export folder not found: {dest_folder}")
    out = base / f"DFX_export_{run.name}_{_dt.datetime.now().strftime('%Y%m%d_%H%M%S')}"
    n = 2
    while out.exists():
        out = base / f"{out.name}_{n}"
        n += 1
    (out / "clips").mkdir(parents=True)
    rows, bad = [], []
    for i, e in enumerate(entries, 1):
        if cancel and cancel():
            raise InterruptedError("export canceled")
        if progress:
            progress(stage="exporting clips", done=i, total=len(entries))
        src = run / e["file"]
        dst = out / "clips" / Path(e["file"]).name
        shutil.copyfile(src, dst)
        h = hashlib.sha256()
        with open(dst, "rb") as f:
            for b in iter(lambda: f.read(16 * 1024 * 1024), b""):
                h.update(b)
        ok = h.hexdigest() == e["sha256"]
        if not ok:
            bad.append(e["item_no"])
        rows.append({"item_no": e["item_no"], "file": f"clips/{dst.name}", "signature": e["signature_id"],
                     "source_offset_hex": f"0x{e['offset']:X}", "length": e["length"], "length_is": e.get("bounded", ""),
                     "channel": e.get("channel", ""), "times": " | ".join(f"{t['label']}: {t['value']}" for t in e["times"]),
                     "duration_s": (e.get("probe") or {}).get("duration_s", ""),
                     "md5": e["md5"], "sha1": e["sha1"], "sha256": e["sha256"], "copy_verified": "yes" if ok else "NO"})
    with open(out / "manifest.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    sess = json.loads((run / "carve_session.json").read_text(encoding="utf-8"))
    from . import APP_NAME, __version__, audit
    c = case or {}
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>DFX clip export - {_h(run.name)}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;color:#1d232b;margin:28px;font-size:13px}}
h1{{color:#20303f;margin:0}} h2{{color:#20303f;border-bottom:2px solid #e39a2d;padding-bottom:3px;margin-top:24px}}
table{{border-collapse:collapse;width:100%;margin-top:8px}} th,td{{border:1px solid #c9d0d8;padding:4px 6px;text-align:left;vertical-align:top}}
th{{background:#eef1f4}} .kv th{{width:200px}} .mono{{font-family:Consolas,monospace}} .small{{font-size:11px}} .sub{{color:#5b6773}}
.warn{{background:#fff4e0;border-left:4px solid #e39a2d;padding:8px;margin:8px 0}} .bad{{color:#b3261e;font-weight:600}}</style></head><body>
<h1>Exported Video Clips</h1><div class="sub">{_h(APP_NAME)} {_h(__version__)} &middot; exported {_utc()}</div>
<div class="warn"><b>Early development build of DFX &mdash; not yet tested on real DVR evidence.</b> The clips are the original carved
files, byte-for-byte; thumbnails are illustrations only.</div>
{'<div class="warn bad">COPY VERIFICATION FAILED for item(s) ' + _h(bad) + '</div>' if bad else ''}
<h2>Case</h2><table class="kv"><tr><th>Case number</th><td>{_h(c.get('case_number'))}</td></tr><tr><th>Examiner</th><td>{_h(c.get('examiner'))}</td></tr>
<tr><th>Agency</th><td>{_h(c.get('agency'))}</td></tr></table>
<h2>Source</h2><table class="kv"><tr><th>Evidence</th><td class="mono">{_h(sess['source']['path'])}</td></tr>
<tr><th>Carve run</th><td class="mono">{_h(run.name)}</td></tr><tr><th>Clips exported</th><td>{len(rows)} (each copy's SHA-256 re-checked: {'all match' if not bad else 'MISMATCH'})</td></tr>
<tr><th>Thumbnails made with</th><td>{_h(idx.get('ffmpeg'))}</td></tr></table>
<h2>Clips</h2><table><tr><th>#</th><th>Thumbnail</th><th>Date / time</th><th>Channel</th><th>Media</th><th>Location</th><th>Hashes (original)</th></tr>
{clip_rows_html(run, entries)}</table>
<p class="small sub">Files are in the <span class="mono">clips</span> folder; <span class="mono">manifest.csv</span> lists the same data.
Device times are as recorded by the recorder unless labeled "Actual".</p>
{audit.html_section(audit.pin(c["folder"]) if c.get("folder") else None)}</body></html>"""
    (out / "export_report.html").write_text(doc, encoding="utf-8")
    log(f"Exported {len(rows)} clip(s) from {run.name} to {out}" + (f" - COPY MISMATCH for {bad}" if bad else " - every copy verified"))
    return {"folder": str(out), "count": len(rows), "verified": not bad, "mismatched": bad}
