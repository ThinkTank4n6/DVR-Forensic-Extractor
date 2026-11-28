"""Validation registry: shareable validation records.

A registry record is a validation result stripped down to what another lab needs
to judge it, with no video and no local paths:

  * which signature definition was tested (definition SHA-256) with which DFX version
  * which recorder the test data came from (make, model, firmware) and whether it
    was a recorder EXPORT or a RAW RECORDER DRIVE - the two prove different things
  * hashes and sizes of every known file, the test image and the negative image
  * the verdict, and the SHA-256 of the full HTML report shipped beside it
  * record_sha256: a hash of the record itself, so a changed record is detected

Records shipped with DFX live in the repository's `validations/` folder
(`validations/<signature id>/<date>_<recorder>.json` + `.html`); records made on
this computer live in %APPDATA%\\DFX\\validations. Either way a record never marks
a signature validated by itself: it is evidence for the examiner to weigh, shown
with whether it matches the signature definition and DFX version in use.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

from . import __version__

SCHEMA = "dfx-validation-record/1"
SOURCE_TYPES = ("recorder export", "raw recorder drive", "unknown")


def builtin_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / "validations"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent.parent / "validations"


def user_dir() -> Path:
    from .server import config_dir
    return config_dir() / "validations"


def record_hash(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "record_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _slug(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9.+-]+", "-", (s or "").strip()).strip("-")
    return s[:40] or "unknown"


def make_record(validation: dict, recorder: dict, notes: str = "") -> dict:
    """Build a registry record from a validation.json (see validate.run_validation)."""
    src = (recorder.get("source_type") or "").strip()
    if src not in SOURCE_TYPES:
        raise ValueError("say where the test data came from: " + ", ".join(SOURCE_TYPES))
    for k in ("make", "model", "firmware"):
        if not (recorder.get(k) or "").strip():
            recorder = dict(recorder, **{k: "unknown"})
    t = validation["test_image"]
    neg = validation.get("negative")
    rec = {
        "schema": SCHEMA,
        "signature_id": validation["signature_id"],
        "signature_name": validation["signature"].get("name", ""),
        "definition_sha256": validation["definition_sha256"],
        "signature": validation["signature"],
        "dfx_version": validation["tool"]["version"],
        "verdict": validation["verdict"],
        "failures": validation["failures"],
        "finished": validation["finished"],
        "recorder": {k: recorder[k].strip() for k in ("make", "model", "firmware")} | {"source_type": src},
        "contributor": {"examiner": validation["case"].get("examiner", ""),
                        "agency": validation["case"].get("agency", "")},
        "known_files": [{"name": k["name"], "size": k["size"], "md5": k["md5"], "sha256": k["sha256"],
                         "status": k["status"], "offset": k["offset"]} for k in validation["known_files"]],
        "test_image": {"kind": t["kind"], "size": t["size"], "md5": t["md5"], "sha256": t["sha256"]},
        "negative": ({"kind": neg["kind"], "size": neg["size"], "sha256": neg["sha256"], "items": neg["items"]}
                     if neg else None),
        "unexpected_items": len(validation["unexpected"]),
        "allow_other": validation["allow_other"],
        "regression": validation.get("regression"),
        "report_sha256": validation.get("report_sha256", ""),
        "notes": notes.strip(),
    }
    rec["record_sha256"] = record_hash(rec)
    return rec


def export(validation_dir: str | Path, recorder: dict, notes: str = "", dest_root: str | Path | None = None) -> Path:
    """Write <dest>/<signature id>/<date>_<make>-<model>-<firmware>.json and the report beside it."""
    vdir = Path(validation_dir)
    v = json.loads((vdir / "validation.json").read_text(encoding="utf-8"))
    report = vdir / "validation_report.html"
    if not report.exists() or hashlib.sha256(report.read_bytes()).hexdigest() != v.get("report_sha256"):
        raise ValueError("the validation report is missing or was changed after the validation; run it again")
    rec = make_record(v, recorder, notes)
    dest = Path(dest_root) if dest_root else user_dir()
    folder = dest / _slug(rec["signature_id"])
    folder.mkdir(parents=True, exist_ok=True)
    date = rec["finished"][:10]
    r = rec["recorder"]
    base = f"{date}_{_slug(r['make'])}-{_slug(r['model'])}-{_slug(r['firmware'])}_{rec['report_sha256'][:8]}"
    out = folder / f"{base}.json"
    if out.exists():
        old = json.loads(out.read_text(encoding="utf-8"))
        if old.get("record_sha256") == rec["record_sha256"]:
            return out                                  # same record already exported
        raise FileExistsError(f"a different record already exists at {out}")
    shutil.copyfile(report, folder / f"{base}.html")
    out.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def check_record(path: Path) -> dict:
    """Load one record and check its integrity and its report."""
    try:
        rec = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return {"file": str(path), "problem": f"can't read record: {e}"}
    problems = []
    if rec.get("schema") != SCHEMA:
        problems.append(f"unknown schema {rec.get('schema')!r}")
    if record_hash(rec) != rec.get("record_sha256"):
        problems.append("record was changed after it was made (record_sha256 does not match)")
    rep = path.with_suffix(".html")
    if not rep.exists():
        problems.append("report file missing")
    elif hashlib.sha256(rep.read_bytes()).hexdigest() != rec.get("report_sha256"):
        problems.append("report file does not match the record's report_sha256")
    rec["file"], rec["report_file"] = str(path), str(rep)
    rec["problem"] = "; ".join(problems)
    return rec


def load_all() -> list[dict]:
    out = []
    for where, d in (("built-in", builtin_dir()), ("this computer", user_dir())):
        if not d.exists():
            continue
        for p in sorted(d.glob("*/*.json")):
            r = check_record(p)
            r["where"] = where
            out.append(r)
    return out


def status(rec: dict, current_definition_sha: str | None) -> str:
    """How a record relates to the signature in use: current / older-dfx / definition-changed / failed / invalid."""
    if rec.get("problem"):
        return "invalid"
    if rec.get("verdict") != "PASS":
        return "failed"
    if current_definition_sha is None or rec.get("definition_sha256") != current_definition_sha:
        return "definition-changed"
    if rec.get("dfx_version") != __version__:
        return "older-dfx"
    return "current"


STATUS_TEXT = {
    "current": "PASS with this signature definition and this DFX version",
    "older-dfx": "PASS with this signature definition, but an older DFX version - re-validate",
    "definition-changed": "PASS for a different definition of this signature - does not apply",
    "failed": "FAIL",
    "invalid": "record failed its integrity check - disregard",
}


def summary(sig_id: str | None, current_definition_sha: str | None, records: list[dict] | None = None) -> list[dict]:
    """Rows for one signature (sig_id=None: every record given)."""
    rows = []
    for r in (records if records is not None else load_all()):
        if sig_id is not None and r.get("signature_id") != sig_id:
            continue
        st = status(r, current_definition_sha)
        rec = r.get("recorder") or {}
        rows.append({"signature_id": r.get("signature_id", ""), "status": st, "status_text": STATUS_TEXT[st], "dfx_version": r.get("dfx_version", ""),
                     "finished": r.get("finished", ""), "where": r.get("where", ""),
                     "recorder": f"{rec.get('make', '')} {rec.get('model', '')} (firmware {rec.get('firmware', '')})",
                     "source_type": rec.get("source_type", ""), "known_files": len(r.get("known_files") or []),
                     "negative": r.get("negative") is not None, "examiner": (r.get("contributor") or {}).get("examiner", ""),
                     "agency": (r.get("contributor") or {}).get("agency", ""), "problem": r.get("problem", ""),
                     "file": r.get("file", ""), "report_file": r.get("report_file", "")})
    order = ["current", "older-dfx", "failed", "definition-changed", "invalid"]
    return sorted(rows, key=lambda x: (order.index(x["status"]), x["finished"]), reverse=False)


def report_path(file: str) -> Path:
    """A record's report, only from inside the registry folders."""
    p = Path(file).resolve()
    for root in (builtin_dir(), user_dir()):
        try:
            p.relative_to(root.resolve())
        except ValueError:
            continue
        if p.suffix.lower() == ".html" and p.is_file():
            return p
    raise ValueError("not a registry report")
