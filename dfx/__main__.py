"""Command line.

  dfx gui      [--port 8788] [--browser | --no-browser]   (default: the DFX desktop window)
  dfx carve    SOURCE OUT_DIR [--sig ID ...] [--all] [--dry-run] [--aligned]
               [--start N] [--end N] [--chunk-mb 64] [--max-items N] [--resume]
  dfx hash     SOURCE
  dfx sigs     [--check FILE.json]
  dfx drives
  dfx doctor
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys

from . import APP_NAME, __version__, DEFAULT_PORT


def _int(v: str) -> int:
    v = v.replace(",", "").strip()
    return int(v, 16) if v.lower().startswith("0x") else int(v)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dfx", description=f"{APP_NAME} {__version__}")
    sub = ap.add_subparsers(dest="cmd")
    g = sub.add_parser("gui")
    g.add_argument("--port", type=int, default=DEFAULT_PORT)
    g.add_argument("--no-browser", action="store_true", help="browser mode: don't open a browser")
    g.add_argument("--browser", action="store_true", help="use your web browser instead of the DFX window")
    c = sub.add_parser("carve")
    c.add_argument("source")
    c.add_argument("out_dir")
    c.add_argument("--sig", action="append", default=[], help="signature id (repeatable)")
    c.add_argument("--all", action="store_true", help="every valid signature, including disabled ones")
    c.add_argument("--dry-run", action="store_true")
    c.add_argument("--aligned", action="store_true")
    c.add_argument("--start", type=_int, default=0)
    c.add_argument("--end", type=_int, default=0)
    c.add_argument("--chunk-mb", type=int, default=64)
    c.add_argument("--max-items", type=int, default=0)
    c.add_argument("--resume", action="store_true")
    h = sub.add_parser("hash")
    h.add_argument("source")
    s = sub.add_parser("sigs")
    s.add_argument("--check", metavar="FILE")
    sub.add_parser("drives")
    sub.add_parser("doctor")
    pk = sub.add_parser("pick", help="(used by the GUI) show a native Open dialog, print JSON")
    pk.add_argument("mode", choices=["file", "files", "folder"])
    pk.add_argument("title", nargs="?", default="")
    idp = sub.add_parser("identify", help="show partitions and recognized file systems on a source (read-only)")
    idp.add_argument("source")
    au = sub.add_parser("audit", help="check a case's hash-chained audit log")
    au.add_argument("action", choices=["verify"])
    au.add_argument("case_folder")
    au.add_argument("--expect", action="append", default=[], metavar="SEQ:HASH",
                    help="a position printed in a DFX report; must still be in the chain (repeatable)")
    rg = sub.add_parser("registry", help="list and check validation registry records")
    rg.add_argument("action", choices=["list", "verify"])
    rg.add_argument("folder", nargs="?", default="", help="(verify) a registry folder, e.g. the repo's validations")
    a = ap.parse_args(argv)

    if a.cmd == "identify":
        from .fsid import identify
        from .source import open_source
        with open_source(a.source) as src:
            r = identify(src)
        print(f"Partitioning: {r['scheme']}")
        for p in r["partitions"]:
            print(f"  #{p['index']}: {p['type']} {p.get('name') or ''} start {p['start']:,} size {p['size']:,}")
        for f in r["filesystems"]:
            print(f"{f['fs']}: marker {f['marker']!r} at 0x{f['offset']:X} ({f['where']})")
            if f.get("note"):
                print(f"  {f['note']}")
        if not r["filesystems"]:
            print(r["summary"])
        return 0

    if a.cmd == "audit":
        from . import audit
        v = audit.verify(a.case_folder)
        print(f"Audit log: {v['file']}")
        if not v["ok"]:
            print(f"FAILED: {v['problem']}" + (f" (line {v['bad_line']})" if v["bad_line"] else ""))
            return 2
        print(f"OK: {v['entries']} entries, every hash and link verified")
        print(f"Last entry: {v['head_seq']}:{v['head_hash']}")
        rc = 0
        for e in a.expect:
            try:
                seq, h = e.split(":", 1)
                hit = audit.contains(a.case_folder, int(seq), h.strip().lower())
            except ValueError:
                hit = False
            print(f"{'OK' if hit else 'NOT FOUND'}: position {e}")
            rc = rc or (0 if hit else 3)
        return rc

    if a.cmd == "registry":
        from . import registry
        if a.action == "verify" and a.folder:
            from pathlib import Path
            recs = [registry.check_record(p) for p in sorted(Path(a.folder).glob("*/*.json"))]
        else:
            recs = registry.load_all()
        bad = 0
        for r in recs:
            rec = r.get("recorder") or {}
            line = (f"{r.get('signature_id', '?'):<14} {r.get('verdict', '?'):<4} DFX {r.get('dfx_version', '?'):<14} "
                    f"{rec.get('make', '')} {rec.get('model', '')} fw {rec.get('firmware', '')} "
                    f"[{rec.get('source_type', '')}]  {r.get('file')}")
            if r.get("problem"):
                bad += 1
                line += f"\n    PROBLEM: {r['problem']}"
            print(line)
        print(f"{len(recs)} record(s), {bad} with problems")
        return 2 if bad else 0

    if a.cmd in (None, "gui"):
        port = getattr(a, "port", DEFAULT_PORT)
        if getattr(a, "browser", False) or getattr(a, "no_browser", False):
            from .server import serve
            return serve(port=port, open_browser=not getattr(a, "no_browser", False)) or 0
        from .desktop import run_desktop
        return run_desktop(port=port)

    if a.cmd == "pick":
        try:
            import tkinter as tk
            from tkinter import filedialog
        except ImportError as e:
            print(json.dumps({"error": f"tkinter is not available ({e})"}))
            return 1
        root = tk.Tk()
        root.withdraw()
        try:
            root.attributes("-topmost", True)
        except tk.TclError:
            pass
        title = a.title or {"file": "Open evidence or sample file", "files": "Choose sample files",
                            "folder": "Choose a folder"}[a.mode]
        if a.mode == "file":
            p = filedialog.askopenfilename(parent=root, title=title)
            paths = [p] if p else []
        elif a.mode == "files":
            paths = list(filedialog.askopenfilenames(parent=root, title=title))
        else:
            p = filedialog.askdirectory(parent=root, title=title, mustexist=False)
            paths = [p] if p else []
        root.destroy()
        print(json.dumps({"paths": [str(Path(x)) for x in paths]}))
        return 0

    from .server import config_dir
    from .carve import SignatureLibrary, Carver, CarveOptions, check
    from .source import open_source, hash_source, list_physical_drives

    lib = SignatureLibrary(config_dir() / "signatures")

    if a.cmd == "sigs":
        if a.check:
            data = json.load(open(a.check, encoding="utf-8"))
            for sig in (data if isinstance(data, list) else [data]):
                errs = check(sig)
                print(f"{sig.get('id', '?'):20} {'OK' if not errs else '; '.join(errs)}")
            return 0
        for sig in lib.all():
            flag = "validated" if sig.get("validated") else "NOT validated"
            on = "on " if sig.get("enabled") else "off"
            prob = f"  PROBLEMS: {'; '.join(sig['problems'])}" if sig.get("problems") else ""
            print(f"[{on}] {sig['id']:16} {sig['mode']:15} {flag:13} {sig['name']}{prob}")
        return 0

    if a.cmd == "drives":
        for d in list_physical_drives():
            print(f"{d['path']:22} {d['size']:>18,} bytes  sector {d['sector_size']}")
        return 0

    if a.cmd == "hash":
        with open_source(a.source) as src:
            r = hash_source(src, progress=lambda d, t: print(f"\r{100 * d / t:5.1f}%", end="", file=sys.stderr))
        print(file=sys.stderr)
        print(f"MD5     {r['md5']}\nSHA-256 {r['sha256']}\nBytes   {r['bytes']:,}")
        return 0

    if a.cmd == "doctor":
        import platform
        from . import version_label
        print(f"{APP_NAME} {version_label()}")
        print(f"Python  {platform.python_version()} ({platform.system()} {platform.release()})")
        ok = sys.version_info >= (3, 11)
        print(f"  Python 3.11+ ............ {'OK' if ok else 'TOO OLD'}")
        from . import vendored
        vend = vendored.verify()
        for v in vend:
            print(f"  {v['name']:<12} {v['version']:<8} {'OK (byte-identical)' if v['ok'] else 'CHANGED - ' + v['reason']}")
        try:
            vendored.ewfprobe(), vendored.mediacarve()
            print("  E01 / length judge ...... loaded")
        except RuntimeError as e:
            print(f"  E01 / length judge ...... FAILED: {e}")
            vend.append({"ok": False})
        from . import videos
        vt = videos.tools()
        print(f"  ffmpeg .................. {vt['version'] or 'not found (needed for thumbnails and previews)'}")
        if vt["ffmpeg"]:
            print(f"    Dahua dhav reader ..... {'yes' if vt['dhav'] else 'no'}; H.264 encoder {'yes' if vt['h264'] else 'no'}")
        try:
            import webview  # noqa: F401
            print("  Desktop window .......... pywebview installed")
        except ImportError:
            print("  Desktop window .......... pywebview not installed (DFX opens in your browser)")
        sigs = lib.all()
        bad = [x for x in sigs if x.get('problems')]
        print(f"  Signatures .............. {len(sigs)} loaded, {len(bad)} with problems")
        print(f"  Config folder ........... {config_dir()}")
        return 0 if ok and not bad and all(v["ok"] for v in vend) else 1

    if a.cmd == "carve":
        sigs = [x for x in lib.all() if not x.get("problems")]
        if a.sig:
            sigs = [x for x in sigs if x["id"] in a.sig]
            missing = set(a.sig) - {x["id"] for x in sigs}
            if missing:
                print(f"unknown or invalid signature(s): {', '.join(sorted(missing))}", file=sys.stderr)
                return 2
        elif not a.all:
            sigs = [x for x in sigs if x.get("enabled")]
        opt = CarveOptions(out_dir=a.out_dir, start=a.start, end=a.end or None,
                           chunk_size=a.chunk_mb * 1024 * 1024, dry_run=a.dry_run,
                           force_sector_aligned=a.aligned, max_items=a.max_items, resume=a.resume)

        def prog(st):
            pct = 100 * st.scanned / st.total if st.total else 100
            print(f"\r{pct:5.1f}%  items {st.items}", end="", file=sys.stderr)

        with open_source(a.source) as src:
            st = Carver(src, sigs, opt, progress=prog, log=lambda m: print(f"\n{m}", file=sys.stderr)).run()
        from .report import build_report
        rep = build_report(a.out_dir)
        print(f"\n{st.items} item(s). Report: {rep}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
