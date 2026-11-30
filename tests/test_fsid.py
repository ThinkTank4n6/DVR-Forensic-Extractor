"""File-system identification (recognition by published markers only)."""
import struct

from dfx.fsid import identify
from dfx.source import open_source
from tests.fixtures import dhav_h264, ffmpeg_ok
import pytest


def _mbr(parts):
    b = bytearray(512)
    for i, (ptype, lba, n) in enumerate(parts):
        e = 446 + 16 * i
        b[e + 4] = ptype
        struct.pack_into("<II", b, e + 8, lba, n)
    b[510:512] = b"\x55\xaa"
    return bytes(b)


def _ident(tmp_path, data):
    p = tmp_path / "x.img"
    p.write_bytes(data)
    with open_source(str(p)) as s:
        return identify(s)


def test_dhfs_marker_in_a_partition(tmp_path):
    img = bytearray(_mbr([(0x83, 2048, 4096)])) + bytes(2048 * 512 - 512)
    vol = bytearray(4096 * 512)
    vol[1024:1031] = b"DHFS4.1"                  # one of the offsets Rzayeva et al. 2025 check
    r = _ident(tmp_path, bytes(img + vol))
    assert r["scheme"] == "MBR" and r["dahua"]
    [f] = r["filesystems"]
    assert f["fs"] == "Dahua DHFS 4.1" and f["offset"] == 2048 * 512 + 1024 and f["where"] == "partition 1"
    assert "DHAV" in f["note"]


def test_dhfs_on_a_drive_without_partition_table(tmp_path):
    vol = bytearray(256 * 1024)
    vol[2048:2055] = b"DHFS4.0"
    r = _ident(tmp_path, bytes(vol))
    assert r["scheme"] == "none" and r["filesystems"][0]["fs"] == "Dahua DHFS 4.0"


def test_standard_file_systems(tmp_path):
    ntfs = bytearray(64 * 1024); ntfs[3:11] = b"NTFS    "; ntfs[510:512] = b"\x55\xaa"
    assert [f["fs"] for f in _ident(tmp_path, bytes(ntfs))["filesystems"]] == ["NTFS"]
    fat = bytearray(64 * 1024); fat[82:90] = b"FAT32   "; fat[510:512] = b"\x55\xaa"
    assert [f["fs"] for f in _ident(tmp_path, bytes(fat))["filesystems"]] == ["FAT32"]
    ext = bytearray(64 * 1024); ext[1080:1082] = b"\x53\xef"
    assert [f["fs"] for f in _ident(tmp_path, bytes(ext))["filesystems"]] == ["ext2/3/4"]


def test_gpt_partition_found(tmp_path):
    img = bytearray(_mbr([(0xEE, 1, 0xFFFFFFFF)])) + bytearray(512) + bytearray(512 * 32) + bytearray(512 * 4096)
    hdr = bytearray(92); hdr[:8] = b"EFI PART"
    struct.pack_into("<QII", hdr, 72, 2, 4, 128)
    img[512:512 + 92] = hdr
    e = bytearray(128); e[:16] = b"\x11" * 16
    struct.pack_into("<QQ", e, 32, 34, 34 + 2000)
    e[56:56 + 8] = "DATA".encode("utf-16-le")
    img[1024:1024 + 128] = e
    img[34 * 512 + 512:34 * 512 + 519] = b"DHFS4.1"
    r = _ident(tmp_path, bytes(img))
    assert r["scheme"] == "GPT" and r["partitions"][0]["name"] == "DATA"
    assert r["dahua"] and r["filesystems"][0]["where"] == "partition 1"


def test_nothing_recognized(tmp_path):
    r = _ident(tmp_path, bytes(70000))
    assert r["filesystems"] == [] and "no known file system marker" in r["summary"]


@pytest.mark.skipif(not ffmpeg_ok(), reason="ffmpeg not installed")
def test_dhfs_evidence_is_logged_and_reported(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path / "app"))
    import time
    from dfx.server import App
    vol = bytearray(4096)
    vol[1024:1031] = b"DHFS4.1"
    data = bytes(vol) + dhav_h264(tmp_path / "c.dav", channel=3) + bytes(5000)
    (tmp_path / "dvr.img").write_bytes(data)
    app = App()
    app.open_case({"folder": str(tmp_path / "case")})
    src = app.set_source(str(tmp_path / "dvr.img"))
    assert src["identified"]["dahua"]
    run = app.start_carve({"signature_ids": ["dahua-dhav"]})
    while app.job["running"]:
        time.sleep(0.05)
    assert app.job["error"] is None
    rep = (tmp_path / "case" / "runs" / run / "report.html").read_text(encoding="utf-8")
    assert "Dahua DHFS 4.1" in rep and "0x400" in rep
    assert "Identified on the evidence" in (tmp_path / "case" / "case_log.txt").read_text()
