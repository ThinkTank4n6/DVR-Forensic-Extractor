"""Hash-chained case audit log: every change, removal, reorder or forged entry is caught."""
import json
import threading

import pytest

from dfx import audit
from dfx.__main__ import main


def _chain(tmp_path, n=5):
    for i in range(n):
        audit.append(tmp_path, f"event {i}", {"i": i} if i % 2 else None)
    return tmp_path / audit.FILE


def _lines(p):
    return p.read_text(encoding="utf-8").splitlines(keepends=True)


def test_intact_chain_verifies(tmp_path):
    _chain(tmp_path)
    v = audit.verify(tmp_path)
    assert v["ok"] and v["entries"] == 5 and v["head_seq"] == 5


@pytest.mark.parametrize("attack", ["edit", "delete", "swap", "forge_rehash", "insert", "truncate_mid"])
def test_tampering_is_detected(tmp_path, attack):
    p = _chain(tmp_path)
    L = _lines(p)
    if attack == "edit":                         # change what happened
        L[2] = L[2].replace("event 2", "event X")
    elif attack == "delete":                     # remove an entry
        del L[2]
    elif attack == "swap":                       # reorder
        L[1], L[2] = L[2], L[1]
    elif attack == "forge_rehash":               # edit AND recompute that entry's own hash
        e = json.loads(L[2])
        e["event"] = "event X"
        e["hash"] = audit.entry_hash(e)
        L[2] = json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n"
    elif attack == "insert":
        L.insert(2, L[1])
    elif attack == "truncate_mid":
        L[4] = L[4][:20]
    p.write_text("".join(L), encoding="utf-8")
    v = audit.verify(tmp_path)
    assert not v["ok"] and v["bad_line"] in (2, 3, 4, 5), v


def test_rewritten_chain_no_longer_matches_a_pinned_report_position(tmp_path):
    p = _chain(tmp_path)
    pinned = audit.pin(tmp_path)
    p.unlink()                                   # attacker rebuilds a clean-looking chain from scratch
    for i in range(5):
        audit.append(tmp_path, f"other {i}")
    assert audit.verify(tmp_path)["ok"]          # internally consistent...
    assert not audit.contains(tmp_path, pinned["seq"], pinned["hash"])   # ...but not the one in the report
    assert main(["audit", "verify", str(tmp_path), "--expect", f"{pinned['seq']}:{pinned['hash']}"]) == 3


def test_parallel_writers_keep_one_unbroken_chain(tmp_path):
    def w(k):
        for i in range(25):
            audit.append(tmp_path, f"t{k}-{i}")
    ts = [threading.Thread(target=w, args=(k,)) for k in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    v = audit.verify(tmp_path)
    assert v["ok"] and v["entries"] == 200


def test_old_case_log_is_pinned_when_chain_starts(tmp_path):
    (tmp_path / "case_log.txt").write_text("2026-11-01 | old entry\n", encoding="utf-8")
    e = audit.start(tmp_path)
    assert e["seq"] == 1 and len(e["data"]["case_log_txt_sha256"]) == 64
    assert audit.start(tmp_path) is None         # only once


def test_case_actions_are_chained_and_reports_pin_the_chain(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path / "app"))
    from dfx.server import App
    from tests.fixtures import build_image
    app = App()
    app.open_case({"folder": str(tmp_path / "case"), "examiner": "Det. T", "case_number": "A-1"})
    img = build_image(tmp_path / "img")["image"]
    app.set_source(str(img))
    name = app.start_carve({"signature_ids": [s["id"] for s in app.lib.all() if s["enabled"]]})
    while app.job["running"]:
        threading.Event().wait(0.05)
    assert app.job["error"] is None, app.job["error"]
    v = audit.verify(tmp_path / "case")
    assert v["ok"] and v["entries"] >= 4
    rep = (tmp_path / "case" / "runs" / name / "report.html").read_text(encoding="utf-8")
    assert "Case audit log" in rep and "Verified when written" in rep


def test_unwritable_audit_log_stops_the_action(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path / "app"))
    from dfx.server import App
    app = App()
    app.open_case({"folder": str(tmp_path / "case")})

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(audit, "append", boom)
    with pytest.raises(RuntimeError, match="audit log could not be written"):
        app.case_log("something")


def test_interrupted_write_is_recovered_not_bricked(tmp_path):
    _chain(tmp_path, 3)
    pinned = audit.pin(tmp_path)
    with open(tmp_path / audit.FILE, "ab") as f:
        f.write(b'{"seq":4,"time":"2026-11-28 1')            # power cut mid-write
    v = audit.verify(tmp_path)
    assert not v["ok"] and "incomplete" in v["problem"]
    e = audit.append(tmp_path, "after restart")             # the case keeps working
    v = audit.verify(tmp_path)
    assert v["ok"] and v["recovered_lines"] == [4] and v["entries"] == 5 and e["seq"] == 5
    assert audit.contains(tmp_path, pinned["seq"], pinned["hash"])
    raw = (tmp_path / audit.FILE).read_bytes()
    assert b'{"seq":4,"time":"2026-11-28 1\n' in raw       # fragment kept, not deleted


def test_cut_just_before_newline_keeps_the_whole_entry(tmp_path):
    _chain(tmp_path, 2)
    p = tmp_path / audit.FILE
    p.write_bytes(p.read_bytes()[:-1])                     # only the final newline was lost
    audit.append(tmp_path, "next")
    v = audit.verify(tmp_path)
    assert v["ok"] and v["entries"] == 3 and v["recovered_lines"] == []


def test_junk_line_without_a_vouching_entry_fails(tmp_path):
    p = _chain(tmp_path, 3)
    L = _lines(p)
    L.insert(1, "garbage\n")
    p.write_text("".join(L), encoding="utf-8")
    v = audit.verify(tmp_path)
    assert not v["ok"] and v["bad_line"] == 2
