"""Tamper-evident case audit log.

Every action DFX takes in a case is appended to `case_audit.jsonl` in the case
folder, one JSON object per line:

    {"seq": 12, "time": "2026-11-28 15:02:11 UTC", "dfx_version": "...",
     "event": "Evidence MD5 ...", "prev": "<hash of entry 11>", "hash": "<sha256>"}

`hash` is the SHA-256 of the entry's canonical JSON without the `hash` field, and
`prev` is the previous entry's hash. Changing, removing or reordering any entry
breaks every hash after it, which `verify()` reports with the first bad line.

What it proves and what it doesn't:
  * It is tamper-EVIDENT, not tamper-proof: someone could rewrite the whole
    file from the start. That is why every DFX report records the chain position
    at the moment the report was written (seq + hash). A report handed over
    (and hashed) fixes that point; a rewritten chain no longer matches it.
  * Cutting entries off the end can't be detected from the file alone - only
    by a report or record that pinned a later position.

The plain-text case_log.txt is still written for reading; the chain is the
record that can be checked.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import threading
from pathlib import Path

FILE = "case_audit.jsonl"
GENESIS = "0" * 64
_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _thread_lock(path: Path) -> threading.Lock:
    key = os.path.normcase(str(path.resolve()))
    with _locks_guard:
        return _locks.setdefault(key, threading.Lock())


class _FileLock:
    """Cross-process lock on a sidecar file, so two DFX copies can't fork the chain."""
    def __init__(self, path: Path):
        self.path = path.with_suffix(".lock")

    def __enter__(self):
        self.f = open(self.path, "a+b")
        if os.name == "nt":
            import msvcrt
            import time
            self.f.seek(0)
            for _ in range(600):                       # up to ~30 s
                try:
                    msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                self.f.close()
                raise OSError("the case audit log is locked by another program")
        else:
            import fcntl
            fcntl.flock(self.f.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        try:
            if os.name == "nt":
                import msvcrt
                self.f.seek(0)
                msvcrt.locking(self.f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.f.fileno(), fcntl.LOCK_UN)
        finally:
            self.f.close()


def _last_entry(path: Path) -> dict | None:
    """Last complete line of the chain (reads backwards; entries are small)."""
    if not path.exists() or path.stat().st_size == 0:
        return None
    with open(path, "rb") as f:
        f.seek(0, 2)
        end = f.tell()
        step, data = 4096, b""
        pos = end
        while pos > 0:
            pos = max(0, pos - step)
            f.seek(pos)
            data = f.read(end - pos)
            lines = data.rstrip(b"\r\n").split(b"\n")
            if len(lines) > 1 or pos == 0:
                break
            step *= 2
    last = data.rstrip(b"\r\n").split(b"\n")[-1]
    try:
        return json.loads(last.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"the case audit log's last line is damaged ({e}); run 'audit verify'") from e


def _write(path: Path, entry: dict) -> None:
    line = json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n"
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(line)
        f.flush()
        os.fsync(f.fileno())


def _new_entry(last: dict | None, event: str, data: dict | None, version: str) -> dict:
    from . import __version__
    entry = {"seq": (last["seq"] + 1) if last else 1, "time": _utc(),
             "dfx_version": version or __version__, "event": event}
    if data:
        entry["data"] = data
    entry["prev"] = last["hash"] if last else GENESIS
    entry["hash"] = entry_hash(entry)
    return entry


def _repair_interrupted(path: Path) -> None:
    """A crash or power cut during a write can leave a partial last line. It is never
    deleted or edited: it is closed off with a newline and followed by a recovery entry
    that records the fragment's SHA-256 and continues the chain from the last good entry.
    verify() accepts a fragment only when such an entry vouches for it."""
    if not path.exists() or path.stat().st_size == 0:
        return
    with open(path, "rb") as f:
        f.seek(-1, 2)
        if f.read(1) == b"\n":
            return
        f.seek(0)
        lines = f.read().split(b"\n")
    fragment, good = lines[-1], lines[:-1]
    last = None
    for raw in reversed(good):
        try:
            last = json.loads(raw.decode("utf-8"))
            break
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue                                   # an earlier vouched-for fragment
    try:                                               # cut exactly before the newline: entry is whole
        e = json.loads(fragment.decode("utf-8"))
        if entry_hash(e) == e.get("hash") and e.get("prev") == (last["hash"] if last else GENESIS):
            with open(path, "ab") as f:
                f.write(b"\n")
                f.flush()
                os.fsync(f.fileno())
            return
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        pass
    with open(path, "ab") as f:
        f.write(b"\n")
    _write(path, _new_entry(last, "Recovered after an interrupted audit-log write (the partial line above was "
                                  "left in place)", {"fragment_sha256": hashlib.sha256(fragment).hexdigest(),
                                                     "fragment_bytes": len(fragment)}, ""))


def append(case_folder: str | Path, event: str, data: dict | None = None, version: str = "") -> dict:
    """Add one entry; returns it (with seq and hash)."""
    path = Path(case_folder) / FILE
    with _thread_lock(path), _FileLock(path):
        _repair_interrupted(path)
        entry = _new_entry(_last_entry(path), event, data, version)
        _write(path, entry)
        return entry


def start(case_folder: str | Path) -> dict | None:
    """Begin the chain for a case that has none yet. A case from an older DFX
    already has case_log.txt: the first entry pins that log by its SHA-256."""
    folder = Path(case_folder)
    if (folder / FILE).exists():
        return None
    old = folder / "case_log.txt"
    data = {}
    if old.exists():
        data = {"case_log_txt_sha256": hashlib.sha256(old.read_bytes()).hexdigest(),
                "case_log_txt_bytes": old.stat().st_size}
    return append(folder, "Audit chain started" + (" (earlier case_log.txt pinned by hash)" if data else ""), data)


def verify(case_folder: str | Path) -> dict:
    """Check every line. Returns {ok, entries, head_seq, head_hash, problem, bad_line, recovered_lines}."""
    path = Path(case_folder) / FILE
    res = {"ok": True, "entries": 0, "head_seq": 0, "head_hash": GENESIS, "problem": "", "bad_line": None,
           "file": str(path), "recovered_lines": []}
    if not path.exists():
        res.update(ok=False, problem="no audit log in this case")
        return res
    lines = path.read_bytes().split(b"\n")
    ends_nl = lines[-1] == b""
    if ends_nl:
        lines.pop()
    prev, seq = GENESIS, 0

    def fail(problem, n):
        res.update(ok=False, problem=problem, bad_line=n)
        return res

    def parse(b):
        try:
            return json.loads(b.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    for n, body in enumerate(lines, 1):
        if not body.strip():
            return fail("blank line inside the log", n)
        last_unterminated = n == len(lines) and not ends_nl
        e = parse(body)
        if e is None:
            nxt = parse(lines[n]) if n < len(lines) else None
            d = (nxt or {}).get("data") or {}
            if (d.get("fragment_sha256") == hashlib.sha256(body).hexdigest()
                    and d.get("fragment_bytes") == len(body) and nxt.get("prev") == prev):
                res["recovered_lines"].append(n)   # vouched for by the next entry, which is checked next
                continue
            if last_unterminated:
                return fail("last entry is incomplete (write interrupted; DFX repairs this on its next entry)", n)
            return fail("line is not valid JSON (damaged or edited)", n)
        if last_unterminated:
            return fail("last entry is incomplete (write interrupted; DFX repairs this on its next entry)", n)
        if e.get("seq") != seq + 1:
            return fail(f"entry number {e.get('seq')} where {seq + 1} was expected "
                        "(an entry was removed, added or moved)", n)
        if e.get("prev") != prev:
            return fail("link to the previous entry is broken (an earlier entry was changed or removed)", n)
        if entry_hash(e) != e.get("hash"):
            return fail("entry was changed after it was written", n)
        prev, seq = e["hash"], e["seq"]
    res.update(entries=seq, head_seq=seq, head_hash=prev)
    return res


def contains(case_folder: str | Path, seq: int, hash_: str) -> bool:
    """True if the chain still has entry `seq` with this hash (a position pinned by a report)."""
    path = Path(case_folder) / FILE
    if not path.exists():
        return False
    with open(path, "rb") as f:
        for raw in f:
            try:
                e = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue                               # a recovered fragment; verify() judges those
            if e.get("seq") == seq:
                return e.get("hash") == hash_
    return False


def pin(case_folder: str | Path) -> dict:
    """The chain position to print in a report: verified state + head."""
    v = verify(case_folder)
    return {"ok": v["ok"], "seq": v["head_seq"], "hash": v["head_hash"], "problem": v["problem"],
            "bad_line": v["bad_line"], "recovered_lines": v.get("recovered_lines", [])}


def html_section(p: dict | None) -> str:
    """Report section for a pinned chain position (see pin())."""
    import html as _html
    if not p:
        return ("<h2>Case audit log</h2><p>This report was not produced inside a DFX case, "
                "so no audit-log position is recorded.</p>")
    if not p.get("ok"):
        return ("<h2>Case audit log</h2><div class='warn'><b>The case audit log did NOT verify when this report "
                f"was written:</b> {_html.escape(str(p.get('problem')))} (line {_html.escape(str(p.get('bad_line')))}). "
                "Entries from that point on can't be relied on.</div>")
    return ("<h2>Case audit log</h2><table class='kv'>"
            f"<tr><th>Verified when written</th><td>Yes &mdash; every entry's hash and link checked</td></tr>"
            f"<tr><th>Entries</th><td>{int(p['seq']):,}</td></tr>"
            + (f"<tr><th>Interrupted writes</th><td>{len(p['recovered_lines'])} (lines "
               f"{', '.join(str(x) for x in p['recovered_lines'])}): a write was cut off, e.g. by a power loss; "
               "the partial line was kept and a recovery entry records its hash</td></tr>"
               if p.get("recovered_lines") else "") +
            f"<tr><th>Last entry hash</th><td class='mono'>{_html.escape(p['hash'])}</td></tr></table>"
            "<p class='small sub'>Every DFX action in this case is recorded in <span class='mono'>case_audit.jsonl</span>, "
            "each entry chained to the previous one by SHA-256. Anyone can re-check the log later with "
            "<span class='mono'>DFX-cli.exe audit verify &lt;case folder&gt; --expect SEQ:HASH</span> using the two values above: "
            "if any entry up to this point was changed, removed or reordered, the check fails.</p>")
