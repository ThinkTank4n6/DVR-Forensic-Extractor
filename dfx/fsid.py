"""Identify the partitioning and file system(s) on a source - recognition only.

DFX does not parse DVR file systems (yet). This module answers the first question an
examiner asks of a drive: what is on it? It reads (never writes) the first sectors,
the MBR/GPT partition table, and the start of each partition, and reports every
marker it recognizes with the exact offset, so the examiner can check it in the Hex tab.

Every marker comes from a public specification or a cited publication (clean-room rule):

  MBR / GPT          0x55AA at 510; "EFI PART" at LBA 1 (UEFI specification)
  NTFS               "NTFS    " at boot sector offset 3 (Microsoft)
  exFAT              "EXFAT   " at boot sector offset 3 (Microsoft exFAT specification)
  FAT32 / FAT16      "FAT32   " at 82 / "FAT16   " or "FAT12   " at 54 (Microsoft FAT specification)
  ext2/3/4           0xEF53 at 1080 (Linux kernel documentation)
  Dahua DHFS         ASCII "DHFS" + version (e.g. "DHFS4.1") near the start of the
                     volume. Rzayeva et al., "Automated Forensic Recovery Methodology
                     for Video Evidence from Hikvision and Dahua DVR/NVR Systems",
                     Information 16(11):983, 2025, doi:10.3390/info16110983 (checks
                     offsets 512, 1024 and 2048). DFX searches the first 64 KiB of the
                     volume, so a marker at a slightly different offset is still found;
                     the offset found is reported.
"""
from __future__ import annotations

import re
import struct

SECTOR = 512
SCAN = 64 * 1024                      # bytes searched at the start of the drive and of each partition
DHFS_RE = re.compile(rb"DHFS(\d+\.\d+)?")

DAHUA_NOTE = ("Dahua DHFS is Dahua's own recorder file system. Its recordings are stored as DHAV "
              "frames (\"DHAV\" header ... \"dhav\" trailer). DFX does not read the DHFS index yet: "
              "recover the video with the 'Dahua DHAV frame chain' signature (Carve tab). "
              "Validate that signature on a known Dahua drive before relying on it.")


def _read(src, off: int, n: int) -> bytes:
    if off < 0 or off >= src.size:
        return b""
    return src.read_full(off, min(n, src.size - off)) if hasattr(src, "read_full") else src.read(off, n)


def _fs_at(src, base: int) -> list[dict]:
    """File systems recognized in a volume starting at `base`."""
    found = []
    head = _read(src, base, SCAN)
    if len(head) >= 512:
        if head[3:11] == b"NTFS    ":
            found.append({"fs": "NTFS", "offset": base + 3, "marker": "NTFS"})
        elif head[3:11] == b"EXFAT   ":
            found.append({"fs": "exFAT", "offset": base + 3, "marker": "EXFAT"})
        elif head[82:90] == b"FAT32   ":
            found.append({"fs": "FAT32", "offset": base + 82, "marker": "FAT32"})
        elif head[54:62] in (b"FAT16   ", b"FAT12   "):
            found.append({"fs": head[54:59].decode(), "offset": base + 54, "marker": head[54:59].decode()})
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        found.append({"fs": "ext2/3/4", "offset": base + 1080, "marker": "0xEF53"})
    m = DHFS_RE.search(head)
    if m:
        ver = (m.group(1) or b"").decode()
        found.append({"fs": "Dahua DHFS" + (f" {ver}" if ver else ""), "offset": base + m.start(),
                      "marker": m.group(0).decode(), "vendor": "dahua", "note": DAHUA_NOTE})
    return found


def _partitions(src) -> tuple[str, list[dict]]:
    mbr = _read(src, 0, SECTOR)
    if len(mbr) < 512 or mbr[510:512] != b"\x55\xaa":
        return "none", []
    gpt = _read(src, SECTOR, SECTOR)
    if gpt[:8] == b"EFI PART":
        entries_lba, count, size = struct.unpack_from("<QII", gpt, 72)
        parts = []
        if 0 < size <= 4096 and 0 < count <= 256:
            table = _read(src, entries_lba * SECTOR, count * size)
            for i in range(count):
                e = table[i * size:(i + 1) * size]
                if len(e) < 56 or e[:16] == b"\x00" * 16:
                    continue
                first, last = struct.unpack_from("<QQ", e, 32)
                name = e[56:128].decode("utf-16-le", "replace").rstrip("\x00")
                parts.append({"index": i + 1, "start": first * SECTOR, "size": (last - first + 1) * SECTOR,
                              "type": "GPT " + e[:16].hex(), "name": name})
        return "GPT", parts
    parts = []
    for i in range(4):
        e = mbr[446 + 16 * i:462 + 16 * i]
        ptype = e[4]
        lba, n = struct.unpack_from("<II", e, 8)
        if ptype and n:
            parts.append({"index": i + 1, "start": lba * SECTOR, "size": n * SECTOR, "type": f"MBR 0x{ptype:02X}",
                          "name": ""})
    # an MBR signature with no partitions is just a boot sector (e.g. a volume without a table)
    return ("MBR" if parts else "none"), parts


def identify(src) -> dict:
    """{'scheme', 'partitions': [...], 'filesystems': [...], 'summary'} for an open Source."""
    scheme, parts = _partitions(src)
    fss = []
    seen = set()

    def add(items, where):
        for f in items:
            if (f["fs"], f["offset"]) not in seen:
                seen.add((f["fs"], f["offset"]))
                fss.append({**f, "where": where})
    for p in parts:                       # partitions first: a marker inside one is attributed to it
        add(_fs_at(src, p["start"]), f"partition {p['index']}")
    add(_fs_at(src, 0), "start of the drive")
    fss.sort(key=lambda f: f["offset"])
    if fss:
        summary = "; ".join(f"{f['fs']} ({f['where']}, marker at 0x{f['offset']:X})" for f in fss)
    else:
        summary = ("no known file system marker found (unknown recorder file system, wiped, encrypted, "
                   "or not a recorder drive)")
    return {"scheme": scheme, "partitions": parts, "filesystems": fss, "summary": summary,
            "dahua": any(f.get("vendor") == "dahua" for f in fss)}
