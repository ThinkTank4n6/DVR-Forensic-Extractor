"""Validation registry records and re-validation (regression check)."""
import json
import time

import pytest

from dfx import registry
from tests.fixtures import ffmpeg_ok
from tests.test_validate import _asf, lab, _run  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(not ffmpeg_ok(), reason="ffmpeg not installed")
REC = {"make": "Dahua", "model": "", "firmware": "", "source_type": "recorder export"}


def _wait(app):
    while app.job["running"]:
        time.sleep(0.05)
    assert app.job["error"] is None, app.job["error"]


def _local(recs):
    return [r for r in recs if r.get("where") == "this computer"]


def test_export_record_has_hashes_not_paths_and_verifies(lab):
    app, t, known = lab
    name, r = _run(app, signature_id="asf-wmv", known_files=known, test_image=str(t / "usb.img"))
    out = app.export_record({"name": name, **REC, "notes": "3 test clips"})
    rec = json.loads(open(out["file"], encoding="utf-8").read())
    text = json.dumps(rec)
    assert str(t) not in text and "usb.img" not in text           # no local paths
    assert rec["recorder"] == {"make": "Dahua", "model": "unknown", "firmware": "unknown",
                               "source_type": "recorder export"}
    assert len(rec["known_files"]) == 3 and rec["verdict"] == "PASS"
    [chk] = _local(registry.load_all())
    assert chk["problem"] == "" and registry.status(chk, r["definition_sha256"]) == "current"
    assert app.export_record({"name": name, **REC, "notes": "3 test clips"})["file"] == out["file"]  # idempotent
    assert "exported as registry record" in (t / "case" / "case_log.txt").read_text()


def test_source_type_is_required(lab):
    app, t, known = lab
    name, _ = _run(app, signature_id="asf-wmv", known_files=known, test_image=str(t / "usb.img"))
    with pytest.raises(ValueError, match="where the test data came from"):
        app.export_record({"name": name, "make": "Dahua", "source_type": ""})


@pytest.mark.parametrize("attack", ["verdict", "report"])
def test_tampered_record_or_report_is_invalid(lab, attack):
    app, t, known = lab
    extra = str(_asf(t / "not_on_usb.asf", 4))
    name, _ = _run(app, signature_id="asf-wmv", known_files=known + [extra], test_image=str(t / "usb.img"))
    out = app.export_record({"name": name, **REC})
    p = out["file"]
    if attack == "verdict":                          # FAIL quietly turned into PASS
        rec = json.loads(open(p, encoding="utf-8").read())
        rec["verdict"], rec["failures"] = "PASS", []
        open(p, "w", encoding="utf-8").write(json.dumps(rec))
    else:
        h = p[:-5] + ".html"
        open(h, "a", encoding="utf-8").write("<!-- edited -->")
    [chk] = _local(registry.load_all())
    assert chk["problem"] and registry.status(chk, None) == "invalid"


def test_status_tracks_definition_and_version(lab, monkeypatch):
    app, t, known = lab
    name, r = _run(app, signature_id="asf-wmv", known_files=known, test_image=str(t / "usb.img"))
    app.export_record({"name": name, **REC})
    [chk] = _local(registry.load_all())
    assert registry.status(chk, "0" * 64) == "definition-changed"
    monkeypatch.setattr(registry, "__version__", "2099.1.1")
    assert registry.status(chk, r["definition_sha256"]) == "older-dfx"


def test_revalidate_identical_and_changed(lab):
    app, t, known = lab
    name, first = _run(app, signature_id="asf-wmv", known_files=known, test_image=str(t / "usb.img"),
                       negative_image=str(t / "clean.img"))
    again = app.revalidate(name)
    _wait(app)
    r2 = json.loads((app._validation_dir() / again / "validation.json").read_text())
    g = r2["regression"]
    assert g["identical"] and not g["definition_changed"] and r2["verdict"] == "PASS"
    assert "Identical: same files recovered" in (app._validation_dir() / again / "validation_report.html").read_text()
    # the test image changes (as if a different image were swapped in under the same name)
    data = bytearray((t / "usb.img").read_bytes())
    data[100:110] = b"X" * 10
    (t / "usb.img").write_bytes(bytes(data))
    third = app.revalidate(name)
    _wait(app)
    g3 = json.loads((app._validation_dir() / third / "validation.json").read_text())["regression"]
    assert not g3["identical"] and any("test image is not the same" in d for d in g3["differences"])


def test_revalidate_names_missing_inputs(lab):
    app, t, known = lab
    name, _ = _run(app, signature_id="asf-wmv", known_files=known, test_image=str(t / "usb.img"))
    (t / "usb.img").unlink()
    with pytest.raises(ValueError, match="no longer at the same place.*usb.img"):
        app.revalidate(name)


def test_carve_report_shows_registry_records(lab):
    app, t, known = lab
    name, _ = _run(app, signature_id="asf-wmv", known_files=known, test_image=str(t / "usb.img"))
    app.export_record({"name": name, **REC})
    app.set_source(str(t / "usb.img"))
    run = app.start_carve({"signature_ids": ["asf-wmv"]})
    _wait(app)
    rep = (t / "case" / "runs" / run / "report.html").read_text(encoding="utf-8")
    assert "Validation registry" in rep and "PASS with this signature definition and this DFX version" in rep
    assert "recorder export" in rep


def test_registry_report_route_is_confined(lab):
    with pytest.raises(ValueError):
        registry.report_path(__file__)
