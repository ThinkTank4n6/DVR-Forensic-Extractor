"""Local web GUI server (127.0.0.1 only)."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import mimetypes
import os
import secrets
import string
import sys
import tempfile
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

from . import APP_NAME, __version__, DEFAULT_PORT, audit
from .source import open_source, hash_source, list_physical_drives, SourceError
from .carve import Carver, CarveOptions, SignatureLibrary, SignatureError, check, normalize
from .report import build_report, build_clock_report
from .clock import DvrStore, ClockError, convert, reference_clock_status

WEB = Path(__file__).resolve().parent / "web"
if getattr(sys, "frozen", False):  # PyInstaller
    WEB = Path(sys._MEIPASS) / "dfx" / "web"  # type: ignore[attr-defined]


def config_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home() / ".config")
    d = Path(base) / "DFX"
    d.mkdir(parents=True, exist_ok=True)
    return d


def utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class App:
    def __init__(self):
        self.cfg = config_dir()
        self.lib = SignatureLibrary(self.cfg / "signatures")
        self.case: dict = {}
        self.source: dict = {}
        self.evidence_hash: dict = {}
        self.job = {"type": None, "running": False, "progress": {}, "log": [], "result": None, "error": None,
                    "seq": 0, "done_seq": 0}
        self._cancel = threading.Event()
        self._lock = threading.Lock()
        self._log_lock = threading.Lock()
        self.token = secrets.token_urlsafe(24)
        self.exports: list[Path] = []
        self._load_settings()

    # ---------------------------------------------------------------- settings
    def _load_settings(self):
        p = self.cfg / "settings.json"
        try:
            s = json.loads(p.read_text(encoding="utf-8"))
            if s.get("last_case") and Path(s["last_case"], "case.json").exists():
                self.open_case({"folder": s["last_case"]}, log=False)
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    def _save_settings(self):
        (self.cfg / "settings.json").write_text(
            json.dumps({"last_case": self.case.get("folder", "")}, indent=2), encoding="utf-8")

    # ---------------------------------------------------------------- case
    def case_log(self, msg: str):
        """Every case action goes to the hash-chained audit log (case_audit.jsonl) first,
        then to the readable case_log.txt. If the audit entry can't be written the action
        fails: an action that isn't recorded must not look as if it was."""
        line = f"{utc()} | {msg}"
        with self._lock:
            self.job["log"].append(line)
            self.job["log"] = self.job["log"][-500:]
        if self.case.get("folder"):
            try:
                audit.append(self.case["folder"], msg)
            except (OSError, ValueError) as e:
                raise RuntimeError(f"the case audit log could not be written ({e}); the action was stopped") from e
            with self._log_lock, open(Path(self.case["folder"]) / "case_log.txt", "a", encoding="utf-8") as f:
                f.write(line + "\n")

    def _require_idle(self, what: str):
        if self.job.get("running"):
            raise RuntimeError(f"can't {what} while a {self.job['type']} job is running - "
                               "wait for it to finish or cancel it")

    def open_case(self, data: dict, log=True):
        if log:
            self._require_idle("open a case")
        folder = (data.get("folder") or "").strip()
        if not folder:
            raise ValueError("choose a case folder")
        d = Path(folder)
        d.mkdir(parents=True, exist_ok=True)
        cj = d / "case.json"
        case = json.loads(cj.read_text(encoding="utf-8")) if cj.exists() else {}
        for k in ("case_number", "examiner", "agency", "description"):
            if data.get(k) is not None and data.get(k) != "":
                case[k] = data[k]
        case["folder"] = str(d.resolve())
        case.setdefault("created", utc())
        cj.write_text(json.dumps(case, indent=2), encoding="utf-8")
        self.case = case
        self._save_settings()
        audit.start(case["folder"])
        if log:
            self.case_log(f"Case opened: {case.get('case_number', '')} at {case['folder']} "
                          f"({APP_NAME} {__version__})")
        ev = d / "evidence.json"
        if ev.exists():
            e = json.loads(ev.read_text(encoding="utf-8"))
            self.source, self.evidence_hash = e.get("source", {}), e.get("hash", {})
            if self.evidence_hash and self.evidence_hash.get("path") != self.source.get("path"):
                self.evidence_hash = {}   # hash from an older build without a path, or a mismatch
        return case

    def _save_evidence(self):
        if self.case.get("folder"):
            (Path(self.case["folder"]) / "evidence.json").write_text(
                json.dumps({"source": self.source, "hash": self.evidence_hash}, indent=2), encoding="utf-8")

    def set_source(self, path: str):
        self._require_idle("change the evidence")
        from .fsid import identify
        with open_source(path) as s:
            self.source = s.describe()
            try:
                self.source["identified"] = identify(s)
            except Exception as e:  # noqa: BLE001
                self.source["identified"] = {"summary": f"identification failed: {e}", "filesystems": [],
                                             "partitions": [], "scheme": "", "dahua": False}
        self.evidence_hash = {}
        self._save_evidence()
        idf = self.source["identified"]
        self.case_log(f"Evidence selected (read-only): {path} - {self.source['size']:,} bytes, "
                      f"type {self.source['kind']}")
        self.case_log(f"Identified on the evidence: partitioning {idf['scheme']}, {len(idf['partitions'])} "
                      f"partition(s); {idf['summary']}")
        return self.source

    # ---------------------------------------------------------------- jobs
    def _start(self, kind: str, target):
        with self._lock:
            if self.job["running"]:
                raise RuntimeError(f"a {self.job['type']} job is already running")
            self._cancel.clear()
            self.job.update(type=kind, running=True, progress={}, result=None, error=None, seq=self.job["seq"] + 1)
            seq = self.job["seq"]

        def wrap():
            try:
                res = target()
                with self._lock:
                    self.job["result"] = res
            except Exception as e:  # noqa: BLE001
                with self._lock:
                    self.job["error"] = str(e)
                self.case_log(f"{kind} failed: {e}")
                traceback.print_exc()
            finally:
                with self._lock:
                    self.job["running"] = False
                    self.job["done_seq"] = seq     # lets the page notice jobs that finished between polls
        threading.Thread(target=wrap, daemon=True).start()

    def start_hash(self):
        if not self.source:
            raise ValueError("select evidence first")
        path = self.source["path"]
        size = self.source["size"]

        def run():
            self.case_log(f"Hashing evidence {path}")
            with open_source(path) as s:
                want_sha1 = "SHA1" in (getattr(s, "stored_hashes", None) or {})
                r = hash_source(s, progress=lambda d, t: self._prog(done=d, total=t),
                                cancel=self._cancel.is_set, sha1=want_sha1)
            r["when"] = utc()
            r["path"] = path
            r["size"] = size
            stored = (self.source.get("stored_hashes") or {}) if self.source.get("path") == path else {}
            if stored:
                r["stored"] = stored
                checks = {a: stored[a] == r[a.lower()] for a in ("MD5", "SHA1") if a in stored and a.lower() in r}
                r["stored_match"] = all(checks.values()) if checks else None
                self.case_log("Acquisition hash stored in the image: "
                              + ", ".join(f"{k} {v}" for k, v in stored.items())
                              + (" - MATCHES" if r["stored_match"] else
                                 " - DOES NOT MATCH the data read" if r["stored_match"] is False else ""))
            if self.source.get("path") == path:   # evidence can't change mid-job, but be certain
                self.evidence_hash = r
                self._save_evidence()
            self.case_log(f"Evidence MD5 {r['md5']}  SHA-256 {r['sha256']}")
            return r
        self._start("hash", run)

    def _prog(self, **kw):
        with self._lock:
            self.job["progress"] = kw

    def start_carve(self, data: dict):
        if not self.case.get("folder"):
            raise ValueError("open or create a case first")
        if not self.source:
            raise ValueError("select evidence first")
        ids = data.get("signature_ids") or []
        sigs = [s for s in self.lib.all() if s["id"] in ids]
        bad = [f"{s['name']}: {'; '.join(s['problems'])}" for s in sigs if s.get("problems")]
        if bad:
            raise ValueError("fix these signatures first - " + " | ".join(bad))
        if not sigs:
            raise ValueError("select at least one signature")
        resume = (data.get("resume_run") or "").strip()
        runs = Path(self.case["folder"]) / "runs"
        if resume:
            out = runs / Path(resume).name
            if not out.exists():
                raise ValueError(f"run {resume} not found")
        else:
            runs.mkdir(parents=True, exist_ok=True)
            out = unique_dir(runs, "carve_" + _dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
        size = int(self.source["size"])
        start = int(data.get("start") or 0)
        end = int(data.get("end") or 0) or size
        if not (0 <= start < end <= size):
            raise ValueError("range must satisfy 0 <= start < end <= evidence size")
        opt = CarveOptions(out_dir=str(out), start=start, end=end,
                           chunk_size=max(1, int(data.get("chunk_mb") or 64)) * 1024 * 1024,
                           dry_run=bool(data.get("dry_run")),
                           force_sector_aligned=bool(data.get("aligned")),
                           max_items=int(data.get("max_items") or 0), resume=bool(resume))
        path = self.source["path"]
        case_snap = dict(self.case)
        hash_snap = dict(self.evidence_hash) if self.evidence_hash.get("path") == path else {}
        dvr_id = (data.get("dvr_id") or "").strip()
        dvr_snapshot = self.store().get(dvr_id) if dvr_id else None
        if dvr_snapshot and not dvr_snapshot.get("measurements"):
            raise ValueError("the selected DVR has no clock measurements yet")

        def run():
            with open_source(path) as s:
                c = Carver(s, sigs, opt,
                           progress=lambda st: self._prog(done=st.scanned, total=st.total,
                                                          items=st.items, elapsed=st.elapsed),
                           cancel=self._cancel.is_set, log=self.case_log)
                st = c.run()
            if dvr_snapshot:
                sp = out / "carve_session.json"
                sess = json.loads(sp.read_text(encoding="utf-8"))
                sess["clock"] = dvr_snapshot
                sp.write_text(json.dumps(sess, indent=2), encoding="utf-8")
                self.case_log(f"Clock offset from DVR '{dvr_snapshot['name']}' applied to report times")
            rep = build_report(out, case_snap, hash_snap)
            self.case_log(f"Report written: {rep}")
            return {"run": out.name, "items": st.items, "canceled": st.canceled}
        self._start("carve", run)
        return out.name

    def store(self) -> DvrStore:
        if not self.case.get("folder"):
            raise ValueError("open or create a case first")
        return DvrStore(self.case["folder"])

    _ref_cache = (0.0, {})

    def time_info(self):
        import time as _t
        ts, st = App._ref_cache
        if _t.time() - ts > 60:
            st = reference_clock_status()
            App._ref_cache = (_t.time(), st)
        now = _dt.datetime.now()
        return {"local": now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "utc": utc(), "status": st}

    def cancel(self):
        self._cancel.set()

    # ---------------------------------------------------------------- runs
    def runs(self):
        if not self.case.get("folder"):
            return []
        d = Path(self.case["folder"]) / "runs"
        out = []
        for r in sorted(d.glob("carve_*"), reverse=True) if d.exists() else []:
            sess = r / "carve_session.json"
            info = {"name": r.name, "complete": sess.exists()}
            if sess.exists():
                s = json.loads(sess.read_text(encoding="utf-8"))
                info.update(items=s["stats"]["items"], canceled=s["stats"]["canceled"], source=s["source"]["path"],
                            finished=s["stats"]["finished"], dry_run=s["options"]["dry_run"])
            out.append(info)
        return out

    # ---------------------------------------------------------------- video clip list
    def _run_dir(self, name: str) -> Path:
        if not self.case.get("folder"):
            raise ValueError("open a case first")
        d = Path(self.case["folder"]) / "runs" / Path(name or "").name
        if not name or not (d / "carve_session.json").exists():
            raise ValueError("choose a finished carve run")
        return d

    def start_videos(self, name: str) -> str:
        from . import videos
        run = self._run_dir(name)
        sess = json.loads((run / "carve_session.json").read_text(encoding="utf-8"))
        if sess["options"].get("dry_run"):
            raise ValueError("this run was a dry run: nothing was carved, so there are no clips to list")

        def job():
            self.case_log(f"Building video clip list for {run.name}")
            idx = videos.build_index(run, log=self.case_log, progress=lambda **kw: self._prog(**kw),
                                     cancel=self._cancel.is_set)
            build_report(run, dict(self.case), self._hash_for(sess))
            self.case_log(f"Report rebuilt with the video clip list: {run / 'report.html'}")
            return {"run": run.name, "clips": len(idx["items"])}
        self._start("videos", job)
        return run.name

    def _hash_for(self, sess: dict) -> dict:
        return self.evidence_hash if self.evidence_hash.get("path") == sess["source"]["path"] else {}

    def videos_state(self, name: str) -> dict:
        from . import videos
        run = self._run_dir(name)
        t = videos.tools()
        return {"run": run.name, "index": videos.load_index(run), "selected": videos.load_selection(run),
                "tools": {"ffmpeg": bool(t["ffmpeg"]), "version": t["version"], "dhav": t["dhav"]}}

    def video_prepare(self, data: dict) -> dict:
        """Make sure the item is playable; returns where to load it and whether it's a re-encoded copy."""
        from . import videos
        run = self._run_dir(data.get("run", ""))
        item = int(data.get("item"))
        path, derived = videos.preview(run, item, log=self.case_log)
        return {"url": f"/videos/{run.name}/media/{item}", "derivative": derived, "file": path.name}

    def video_select(self, data: dict) -> list[int]:
        from . import videos
        run = self._run_dir(data.get("run", ""))
        idx = videos.load_index(run) or {"items": []}
        known = {e["item_no"] for e in idx["items"]}
        sel = [int(x) for x in data.get("selected") or []]
        bad = [x for x in sel if x not in known]
        if bad:
            raise ValueError(f"not in the clip list: {bad}")
        old = set(videos.load_selection(run))
        new = videos.save_selection(run, sel)
        added, removed = sorted(set(new) - old), sorted(old - set(new))
        if added or removed:
            self.case_log(f"Clip selection for {run.name}: " + "; ".join(
                x for x in ((f"selected {added}" if added else ""), (f"unselected {removed}" if removed else "")) if x)
                + f" ({len(new)} selected)")
        return new

    def start_video_export(self, data: dict) -> str:
        from . import videos
        run = self._run_dir(data.get("run", ""))
        items = [int(x) for x in data.get("items") or []]
        folder = (data.get("folder") or "").strip()
        if not items:
            raise ValueError("select at least one clip")
        if not folder:
            raise ValueError("choose the export folder")
        case = dict(self.case)

        def job():
            self.case_log(f"Exporting {len(items)} clip(s) from {run.name} to {folder}: items {items}")
            r = videos.export(run, items, folder, case, log=self.case_log, progress=lambda **kw: self._prog(**kw),
                              cancel=self._cancel.is_set)
            rep = Path(r["folder"]) / "export_report.html"
            self.case_log(f"Export report {rep}: SHA-256 {hashlib.sha256(rep.read_bytes()).hexdigest()}")
            with self._lock:
                self.exports.append(rep)            # only reports DFX itself wrote can be opened by URL
                r["export_id"] = len(self.exports) - 1
            return r
        self._start("export", job)
        return run.name

    def run_items(self, name: str):
        import csv
        p = Path(self.case["folder"]) / "runs" / Path(name).name / "carve_log.csv"
        if not p.exists():
            return []
        with open(p, newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))

    # ---------------------------------------------------------------- signatures
    TEST_MAX_BYTES = 2 * 1024 ** 3

    def test_signature(self, sig: dict, path: str, limit: int = 50, max_bytes: int | None = None):
        """Dry-run one signature on a sample. Capped so a whole drive can't tie up the GUI."""
        errs = check(sig)
        if errs:
            raise SignatureError("; ".join(errs))
        cap = int(max_bytes or self.TEST_MAX_BYTES)
        with tempfile.TemporaryDirectory() as td, open_source(path) as s:
            c = Carver(s, [normalize(sig)], CarveOptions(out_dir=td, dry_run=True, max_items=limit,
                                                         end=min(s.size, cap)))
            st = c.run()
            return {"items": [i.row() for i in c.items], "rejected": st.rejected,
                    "scanned": st.scanned, "source_size": s.size,
                    "capped": s.size > cap, "max_items_hit": len(c.items) >= limit}

    # ---------------------------------------------------------------- hex viewer (read-only)
    HEX_MAX = 64 * 1024

    def _hex_source(self, data: dict):
        if data.get("target") == "evidence":
            if not self.source:
                raise ValueError("select evidence first")
            return open_source(self.source["path"])
        path = (data.get("path") or "").strip()
        if not path:
            raise ValueError("choose a file")
        return open_source(path)

    def hex_read(self, data: dict) -> dict:
        with self._hex_source(data) as s:
            off = max(0, min(int(data.get("offset") or 0), max(0, s.size - 1)))
            n = max(1, min(int(data.get("length") or 1024), self.HEX_MAX))
            b = s.read_full(off, n)
            return {"size": s.size, "offset": off, "hex": b.hex(), "path": s.path, "kind": s.kind}

    def hex_find(self, data: dict) -> dict:
        import re
        from .carve.signatures import hex_to_regex, parse_hex
        q = (data.get("query") or "")
        if not q:
            raise ValueError("enter hex bytes (?? = any byte) or text")
        if data.get("mode") == "text":
            rx = re.compile(re.escape(q.encode("utf-8")), re.IGNORECASE if data.get("nocase") else 0)
            qlen = len(q.encode("utf-8"))
        else:
            rx = re.compile(hex_to_regex(q), re.DOTALL)
            qlen = len(parse_hex(q))
        limit = int(data.get("max_scan") or 2 * 1024 ** 3)
        chunk = 32 * 1024 * 1024
        with self._hex_source(data) as s:
            pos = max(0, int(data.get("offset") or 0))
            end = min(s.size, pos + limit)
            while pos < end:
                buf = s.read_full(pos, min(chunk + qlen, end - pos + qlen))
                if not buf:
                    break
                m = rx.search(buf)
                if m and m.start() < chunk:
                    return {"found": pos + m.start(), "scanned": pos + m.start() - int(data.get("offset") or 0)}
                pos += chunk
            return {"found": None, "scanned": end - int(data.get("offset") or 0), "stopped_at": end,
                    "end_of_source": end >= s.size}

    # ---------------------------------------------------------------- learner
    LEARN_RANGE_MAX = 64 * 1024 * 1024

    def learn(self, data: dict) -> dict:
        from .learn import learn, sample_from_file, sample_from_bytes
        samples = []
        for it in data.get("samples") or []:
            if it.get("kind") == "evidence":
                if not self.source:
                    raise ValueError("select evidence first")
                off, ln = int(it["offset"]), int(it["length"])
                if ln <= 0 or ln > self.LEARN_RANGE_MAX:
                    raise ValueError(f"an evidence sample must be 1 byte to {self.LEARN_RANGE_MAX // 1048576} MB")
                with open_source(self.source["path"]) as s:
                    b = s.read_full(off, ln)
                samples.append(sample_from_bytes(f"evidence@0x{off:X}", b,
                                                 f"{self.source['path']} @ 0x{off:X} (+{ln:,})"))
            else:
                samples.append(sample_from_file(it["path"]))
        r = learn(samples, sig_id=(data.get("id") or "").strip(), name=(data.get("name") or "").strip())
        self.case_log(f"Signature learner ran on {len(samples)} sample(s): mode {r['signature']['mode']}, "
                      f"header {r['signature']['header']}, self-test {'passed' if r['self_test']['passed'] else 'FAILED'}")
        return r

    # ---------------------------------------------------------------- validation
    def _validation_dir(self) -> Path:
        if not self.case.get("folder"):
            raise ValueError("open or create a case first: validation records are kept in the case")
        return Path(self.case["folder"]) / "validation"

    def start_validation(self, data: dict) -> str:
        from .validate import run_validation
        sig = self.lib.get((data.get("signature_id") or "").strip())
        if not sig:
            raise ValueError("choose the signature to validate")
        if sig.get("problems"):
            raise ValueError("fix the signature first: " + "; ".join(sig["problems"]))
        known = [p for p in (data.get("known_files") or []) if p]
        test_image = (data.get("test_image") or "").strip()
        negative = (data.get("negative_image") or "").strip()
        if not known or not test_image:
            raise ValueError("add the known files and choose the test image")
        previous = data.get("_previous")
        self._require_idle("start a validation")
        out = unique_dir(self._validation_dir(), f"{sig['id']}_{_dt.datetime.now().strftime('%Y%m%d_%H%M%S')}")
        out.mkdir(parents=True)
        name = out.name
        case = dict(self.case)

        def run():
            self.case_log(("Re-validation" if previous else "Validation") + f" started: signature {sig['id']}, "
                          f"{len(known)} known file(s), test image {test_image}"
                          + (f", negative image {negative}" if negative else "")
                          + (f" (repeating {data.get('_previous_name')})" if previous else ""))
            r = run_validation(sig, known, test_image, out, negative_image=negative,
                               allow_other=bool(data.get("allow_other")), case=case, log=self.case_log,
                               progress=lambda **kw: self._prog(**kw), cancel=self._cancel.is_set,
                               previous=previous)
            if r.get("regression"):
                g = r["regression"]
                self.case_log(f"Re-validation of {sig['id']}: {r['verdict']}; "
                              + ("identical to the earlier run" if g["identical"]
                                 else "DIFFERENT from the earlier run: " + "; ".join(g["differences"])))
            self.case_log(f"Validation record {name}: report SHA-256 {r['report_sha256']}")
            return {"validation": name, "verdict": r["verdict"]}
        self._start("validate", run)
        return name

    def _validation_record(self, name: str) -> tuple[Path, dict]:
        d = self._validation_dir() / Path(name).name
        p = d / "validation.json"
        if not p.exists():
            raise ValueError("validation record not found")
        return d, json.loads(p.read_text(encoding="utf-8"))

    def revalidate(self, name: str) -> str:
        """Run a saved validation again - same known files, test image, negative image -
        with the signature as it is now and this DFX version, and compare the results."""
        d, r = self._validation_record(name)
        known = [k["path"] for k in r["known_files"]]
        neg = (r.get("negative") or {}).get("path", "")
        missing = [p for p in known + [r["test_image"]["path"]] + ([neg] if neg else []) if not Path(p).exists()]
        if missing:
            raise ValueError("these inputs of the earlier validation are no longer at the same place: "
                             + "; ".join(missing))
        return self.start_validation({"signature_id": r["signature_id"], "known_files": known,
                                      "test_image": r["test_image"]["path"], "negative_image": neg,
                                      "allow_other": r["allow_other"], "_previous": r, "_previous_name": name})

    def export_record(self, data: dict) -> dict:
        from . import registry
        d, r = self._validation_record(data.get("name", ""))
        out = registry.export(d, {k: data.get(k, "") for k in ("make", "model", "firmware", "source_type")},
                              data.get("notes", ""))
        rec = json.loads(out.read_text(encoding="utf-8"))
        self.case_log(f"Validation {d.name} exported as registry record {out} "
                      f"(record SHA-256 {rec['record_sha256']})")
        return {"file": str(out), "folder": str(out.parent), "record_sha256": rec["record_sha256"]}

    def registry(self) -> list[dict]:
        from . import registry
        from .validate import definition_sha256
        recs = registry.load_all()
        out = []
        for sg in self.lib.all():
            rows = registry.summary(sg["id"], definition_sha256(sg) if not sg.get("problems") else None, recs)
            if rows:
                out.append({"signature_id": sg["id"], "name": sg["name"], "records": rows})
        known = {sg["id"] for sg in self.lib.all()}
        orphans = [r for r in recs if r.get("signature_id") not in known]
        if orphans:
            out.append({"signature_id": "", "name": "(signatures not in this library)",
                        "records": registry.summary(None, None, orphans)})
        return out

    def validations(self) -> list[dict]:
        d = self._validation_dir() if self.case.get("folder") else None
        out = []
        for p in sorted(d.glob("*/validation.json"), reverse=True) if d and d.exists() else []:
            try:
                r = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            out.append({"name": p.parent.name, "verdict": r["verdict"], "signature_id": r["signature_id"],
                        "finished": r["finished"], "failures": r["failures"],
                        "known": len(r["known_files"]),
                        "recovered": sum(1 for k in r["known_files"] if k["status"] == "recovered"),
                        "unexpected": len(r["unexpected"]),
                        "negative": (r["negative"] or {}).get("items"),
                        "regression": r.get("regression")})
        return out

    def mark_validated(self, name: str) -> dict:
        from .validate import definition_sha256
        p = self._validation_dir() / Path(name).name / "validation.json"
        if not p.exists():
            raise ValueError("validation record not found")
        r = json.loads(p.read_text(encoding="utf-8"))
        if r["verdict"] != "PASS":
            raise ValueError("only a PASS validation can mark a signature validated")
        if r["tool"]["version"] != __version__:
            raise ValueError(f"this validation was run with DFX {r['tool']['version']}; run it again with {__version__}")
        sig = self.lib.get(r["signature_id"])
        if not sig:
            raise ValueError(f"signature {r['signature_id']} no longer exists")
        if definition_sha256(sig) != r["definition_sha256"]:
            raise ValueError("the signature was changed after this validation; validate it again")
        report = Path(r["report"])
        rsha = hashlib.sha256(report.read_bytes()).hexdigest() if report.exists() else ""
        if rsha != r.get("report_sha256"):
            raise ValueError("the validation report was changed or is missing; validate again")
        sig = dict(sig)
        sig["validated"] = True
        sig["validation"] = {"date": r["finished"], "dfx_version": r["tool"]["version"],
                             "examiner": r["case"].get("examiner", ""), "report": str(report),
                             "report_sha256": rsha, "definition_sha256": r["definition_sha256"],
                             "known_files": len(r["known_files"]),
                             "negative_control": r["negative"] is not None}
        note = (f"Validated {r['finished']} with {APP_NAME} {r['tool']['version']} by "
                f"{r['case'].get('examiner') or 'the examiner'}: {len(r['known_files'])} known file(s) recovered "
                f"byte-for-byte" + (", negative control clean" if r["negative"] else "") + f". Report {report}.")
        sig["notes"] = (sig.get("notes", "") + " " + note).strip()
        saved = self.lib.save_user(sig)
        self.case_log(f"Signature {saved['id']} marked VALIDATED from validation {name} (report SHA-256 {rsha})")
        return saved

    def save_signature(self, data: dict) -> dict:
        """Editor save. Keeps a DFX validation record only while the definition is unchanged."""
        from .validate import definition_sha256
        old = self.lib.get((data.get("id") or "").strip())
        rec = data.get("validation") if "validation" in data else (old or {}).get("validation")
        if rec and rec.get("definition_sha256") != definition_sha256(data):
            data = dict(data, validated=False, validation=None)
            self.case_log(f"Signature {data.get('id')} changed: its validation no longer applies (validated cleared)")
        else:
            data = dict(data, validation=rec)
        return self.lib.save_user(data)

    def state(self):
        with self._lock:
            job = json.loads(json.dumps(self.job))
        from . import version_label, IS_PRERELEASE
        return {"app": APP_NAME, "mode": getattr(self, "mode", "browser"), "version": __version__, "version_label": version_label(),
                "prerelease": IS_PRERELEASE, "case": self.case,
                "source": self.source, "evidence_hash": self.evidence_hash, "job": job,
                "platform": sys.platform}


def browse(path: str):
    if not path:
        if sys.platform.startswith("win"):
            drives = [f"{c}:\\" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]
            return {"path": "", "parent": "", "dirs": drives, "files": []}
        path = str(Path.home())
    p = Path(path)
    if p.is_file():
        p = p.parent
    dirs, files = [], []
    try:
        for e in sorted(p.iterdir(), key=lambda x: x.name.lower()):
            try:
                if e.is_dir():
                    dirs.append(e.name)
                elif e.is_file():
                    files.append({"name": e.name, "size": e.stat().st_size})
            except OSError:
                continue
    except OSError as e:
        return {"path": str(p), "parent": str(p.parent), "dirs": [], "files": [], "error": str(e)}
    parent = "" if p.parent == p else str(p.parent)
    return {"path": str(p), "parent": parent, "dirs": dirs, "files": files}


def unique_dir(parent: Path, base: str) -> Path:
    """parent/base, or parent/base_2, _3 ... if a run or validation started the same second."""
    p, n = parent / base, 2
    while p.exists():
        p = parent / f"{base}_{n}"
        n += 1
    return p


def native_pick(mode: str, title: str = "") -> dict:
    """Show a real Windows Open dialog. Runs in a child process (`dfx pick`): Tk must
    own its own main thread, and a crash there can't take the server down."""
    import subprocess
    mode = mode if mode in ("file", "files", "folder") else "file"
    cmd = ([sys.executable, "pick", mode, title] if getattr(sys, "frozen", False)
           else [sys.executable, "-m", "dfx", "pick", mode, title])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=900,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return {"paths": [], "error": "the Open dialog timed out"}
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    except (ValueError, IndexError):
        out = {}
    if r.returncode != 0 or "paths" not in out:
        return {"paths": [], "error": out.get("error") or (r.stderr.strip()[-300:] or "the Open dialog is not available")}
    return out


def open_in_os(path: Path):
    if sys.platform.startswith("win"):
        os.startfile(str(path))  # type: ignore[attr-defined]
    else:   # no shell: a quote in a folder name can't inject a command
        import subprocess
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_handler(app: App, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        server_version = f"DFX/{__version__}"

        def log_message(self, fmt, *args):  # quiet console
            pass

        def _json(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self):
            if self.headers.get("Host") not in allowed_hosts:
                self._json({"error": "bad host"}, 403)
                return False
            return True

        def _file(self, p: Path, ctype=None):
            if not p.is_file():
                return self._json({"error": "not found"}, 404)
            data = p.read_bytes()
            if p.name == "index.html":
                data = data.replace(b"__DFX_TOKEN__", app.token.encode())
            self.send_response(200)
            self.send_header("Content-Type", ctype or mimetypes.guess_type(str(p))[0] or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _file_range(self, p: Path, ctype: str):
            """Stream a file with HTTP Range support (video seeking needs it)."""
            size = p.stat().st_size
            start, end, code = 0, size - 1, 200
            rng = self.headers.get("Range", "")
            if rng.startswith("bytes="):
                a, _, b = rng[6:].split(",")[0].partition("-")
                try:
                    if a:
                        start, end = int(a), (int(b) if b else size - 1)
                    else:                                   # suffix range: last N bytes
                        start, end = max(0, size - int(b)), size - 1
                except ValueError:
                    start, end = 0, size - 1
                if start >= size or start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.end_headers()
                    return
                end, code = min(end, size - 1), 206
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(end - start + 1))
            if code == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                with open(p, "rb") as f:
                    f.seek(start)
                    left = end - start + 1
                    while left > 0:
                        b = f.read(min(1 << 20, left))
                        if not b:
                            break
                        self.wfile.write(b)
                        left -= len(b)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass                                        # the player stopped or seeked

        def do_GET(self):
            if not self._host_ok():
                return
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if u.path in ("/", "/index.html"):
                    return self._file(WEB / "index.html", "text/html; charset=utf-8")
                if u.path in ("/manual", "/manual.html"):
                    return self._file(WEB / "manual.html", "text/html; charset=utf-8")
                if u.path.startswith("/static/"):
                    name = Path(unquote(u.path[8:])).name
                    return self._file(WEB / name)
                if u.path.startswith("/runs/") and app.case.get("folder"):
                    parts = unquote(u.path[6:]).split("/")
                    if len(parts) == 2 and parts[1] == "report.html":
                        return self._file(Path(app.case["folder"]) / "runs" / Path(parts[0]).name / "report.html",
                                          "text/html; charset=utf-8")
                if u.path.startswith("/videos/") and app.case.get("folder"):
                    from . import videos
                    parts = unquote(u.path[8:]).split("/")
                    if len(parts) == 3 and parts[1] in ("thumb", "media") and parts[2].isdigit():
                        run = app._run_dir(parts[0])
                        if parts[1] == "thumb":
                            return self._file(run / "thumbs" / f"{int(parts[2]):06d}.jpg", "image/jpeg")
                        path, _ = videos.preview(run, int(parts[2]))     # cached: made by /api/videos/prepare
                        return self._file_range(path, mimetypes.guess_type(str(path))[0] or "video/mp4")
                    return self._json({"error": "not found"}, 404)
                if u.path.startswith("/exports/") and u.path.endswith("/export_report.html"):
                    n = u.path.split("/")[2]
                    if n.isdigit() and int(n) < len(app.exports):
                        return self._file(app.exports[int(n)], "text/html; charset=utf-8")
                    return self._json({"error": "not found"}, 404)
                if u.path == "/api/videos":
                    return self._json(app.videos_state(q.get("run", "")))
                if u.path == "/api/state":
                    return self._json(app.state())
                if u.path == "/api/signatures":
                    return self._json(app.lib.all())
                if u.path == "/api/drives":
                    return self._json(list_physical_drives())
                if u.path == "/api/browse":
                    return self._json(browse(q.get("path", "")))
                if u.path == "/api/time":
                    return self._json(app.time_info())
                if u.path == "/api/dvrs":
                    st = app.store()
                    return self._json([st.summary(d) for d in st.all()])
                if u.path.startswith("/clock/") and u.path.endswith("/report.html") and app.case.get("folder"):
                    did = Path(unquote(u.path[7:-12])).name
                    return self._file(Path(app.case["folder"]) / f"clock_report_{did}.html", "text/html; charset=utf-8")
                if u.path == "/api/registry":
                    return self._json(app.registry())
                if u.path == "/registry/report.html":
                    from . import registry
                    try:
                        return self._file(registry.report_path(q.get("file", "")), "text/html; charset=utf-8")
                    except ValueError:
                        return self._json({"error": "not found"}, 404)
                if u.path == "/api/validations":
                    return self._json(app.validations() if app.case.get("folder") else [])
                if u.path.startswith("/validation/") and u.path.endswith("/report.html") and app.case.get("folder"):
                    vn = Path(unquote(u.path[12:-12])).name
                    return self._file(app._validation_dir() / vn / "validation_report.html", "text/html; charset=utf-8")
                if u.path == "/api/runs":
                    return self._json(app.runs())
                if u.path == "/api/run":
                    return self._json(app.run_items(q.get("name", "")))
                return self._json({"error": "not found"}, 404)
            except Exception as e:  # noqa: BLE001
                return self._json({"error": str(e)}, 400)

        def do_POST(self):
            if not self._host_ok():
                return
            if self.headers.get("X-DFX-Token") != app.token:
                return self._json({"error": "missing or bad token"}, 403)
            n = int(self.headers.get("Content-Length") or 0)
            try:
                data = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return self._json({"error": "bad JSON"}, 400)
            p = urlparse(self.path).path
            try:
                if p == "/api/case":
                    return self._json(app.open_case(data))
                if p == "/api/source":
                    return self._json(app.set_source(data.get("path", "")))
                if p == "/api/hash":
                    app.start_hash()
                    return self._json({"ok": True})
                if p == "/api/carve":
                    return self._json({"run": app.start_carve(data)})
                if p == "/api/cancel":
                    app.cancel()
                    return self._json({"ok": True})
                if p == "/api/signatures":
                    s = app.save_signature(data)
                    app.case_log(f"Signature saved: {s['id']} ({s['name']})")
                    return self._json(s)
                if p == "/api/signatures/delete":
                    ok = app.lib.delete_user(data.get("id", ""))
                    if ok:
                        app.case_log(f"User signature deleted: {data.get('id')}")
                    return self._json({"ok": ok})
                if p == "/api/signatures/test":
                    return self._json(app.test_signature(data.get("signature", {}), data.get("path", ""),
                                                         int(data.get("limit") or 50)))
                if p == "/api/dvrs":
                    d = app.store().save_dvr(data)
                    app.case_log(f"DVR record saved: {d['name']} ({d['id']})")
                    return self._json(d)
                if p == "/api/dvrs/delete":
                    ok = app.store().delete_dvr(data.get("id", ""))
                    if ok:
                        app.case_log(f"DVR record deleted: {data.get('id')}")
                    return self._json({"ok": ok})
                if p == "/api/dvrs/measure":
                    if data.get("reference_kind") == "workstation":
                        data["reference_status"] = app.time_info()["status"]
                    m = app.store().add_measurement(data.get("dvr_id", ""), data, app.case.get("examiner", ""))
                    app.case_log(f"Clock measurement for DVR {data.get('dvr_id')}: DVR {m['dvr_time']} / "
                                 f"reference {m['reference_time']} ({m['reference_source']}) -> {m['offset_text']}")
                    return self._json(m)
                if p == "/api/dvrs/measure/delete":
                    ok = app.store().delete_measurement(data.get("dvr_id", ""), data.get("id", ""))
                    if ok:
                        app.case_log(f"Clock measurement {data.get('id')} deleted from DVR {data.get('dvr_id')}")
                    return self._json({"ok": ok})
                if p == "/api/clock/convert":
                    st = app.store()
                    d = st.get(data.get("dvr_id", ""))
                    r = convert(d, data.get("time", ""), data.get("direction", "dvr_to_actual"),
                                use_drift=data.get("use_drift", True))
                    if data.get("log"):
                        r = st.log_conversion(d["id"], r, data.get("label", ""))
                        app.case_log(f"Time conversion ({d['name']}): {data.get('label', '')} DVR {r['dvr_time']} = "
                                     f"actual {r['actual_time']} [{r['offset_hms']}]")
                    return self._json(r)
                if p == "/api/clock/report":
                    d = app.store().get(data.get("dvr_id", ""))
                    out = Path(app.case["folder"]) / f"clock_report_{d['id']}.html"
                    build_clock_report(d, app.case, out)
                    app.case_log(f"Clock offset worksheet written: {out}")
                    return self._json({"url": f"/clock/{d['id']}/report.html"})
                if p == "/api/hex":
                    return self._json(app.hex_read(data))
                if p == "/api/hex/find":
                    return self._json(app.hex_find(data))
                if p == "/api/learn":
                    return self._json(app.learn(data))
                if p == "/api/pick":
                    return self._json(native_pick(data.get("mode", "file"), data.get("title", "")))
                if p == "/api/validate":
                    return self._json({"validation": app.start_validation(data)})
                if p == "/api/videos/build":
                    return self._json({"run": app.start_videos(data.get("run", ""))})
                if p == "/api/videos/prepare":
                    return self._json(app.video_prepare(data))
                if p == "/api/videos/select":
                    return self._json({"selected": app.video_select(data)})
                if p == "/api/videos/export":
                    return self._json({"run": app.start_video_export(data)})
                if p == "/api/validate/rerun":
                    return self._json({"validation": app.revalidate(data.get("name", ""))})
                if p == "/api/validate/export":
                    return self._json(app.export_record(data))
                if p == "/api/validate/mark":
                    return self._json(app.mark_validated(data.get("name", "")))
                if p == "/api/report":
                    run = Path(app.case["folder"]) / "runs" / Path(data.get("run", "")).name
                    sess = json.loads((run / "carve_session.json").read_text(encoding="utf-8"))
                    rep = build_report(run, app.case, app._hash_for(sess))
                    app.case_log(f"Report rebuilt: {rep}")
                    return self._json({"report": str(rep)})
                if p == "/api/open":
                    base = Path(app.case["folder"])
                    run = data.get("run")
                    target = base / "runs" / Path(run).name if run else base
                    open_in_os(target)
                    return self._json({"ok": True})
                return self._json({"error": "not found"}, 404)
            except (ValueError, RuntimeError, SourceError, SignatureError, FileExistsError, OSError, ClockError) as e:
                return self._json({"error": str(e)}, 400)

    return H


class ExclusiveServer(ThreadingHTTPServer):
    """Owns its port outright. Python's HTTPServer sets SO_REUSEADDR, which on Windows
    lets a SECOND program bind a port that is already in use - two servers would then
    share 127.0.0.1:8788 and Windows would pick which one answers. Windows needs
    SO_EXCLUSIVEADDRUSE (and no SO_REUSEADDR); elsewhere SO_REUSEADDR is safe (it only
    allows rebinding after TIME_WAIT)."""
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt":
            import socket
            self.socket.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", -5), 1)
        super().server_bind()


def make_server(port: int = DEFAULT_PORT):
    """(httpd, app) bound to 127.0.0.1:port. Raises OSError if the port is taken."""
    app = App()
    return ExclusiveServer(("127.0.0.1", port), make_handler(app, port)), app


def serve(port: int = DEFAULT_PORT, open_browser: bool = True):
    try:
        httpd, app = make_server(port)
    except OSError as e:
        print(f"{APP_NAME} could not start on port {port}: {e.strerror or e}.\n"
              f"DFX may already be running - open http://127.0.0.1:{port}/ - "
              f"or start it on another port:  python -m dfx gui --port {port + 2}")
        return 1
    url = f"http://127.0.0.1:{port}/"
    print(f"{APP_NAME} {__version__} running at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
