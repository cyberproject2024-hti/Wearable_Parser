"""File identification + wrappers around open-source engines (binwalk, unblob, 7-Zip, editcap).
All external tools run without a shell, with timeouts and no stdin. Missing tools are reported, never silently skipped."""
import gzip, json, os, re, zlib, sqlite3, subprocess, tarfile, time, zipfile
from pathlib import Path
import numpy as np
from . import tools

TOOLS = ("binwalk", "unblob", "7z", "file", "exiftool", "strings", "editcap", "tshark")
def available(): return tools.available(TOOLS)

def run(cmd, timeout=300, log=None, should_cancel=None):
    t = time.time()
    try:
        p = tools.run_command(
            cmd, timeout, should_cancel=should_cancel, text=True, errors="replace"
        )
    except subprocess.TimeoutExpired:
        if log is not None: log.append({"tool": cmd[0], "cmd": " ".join(cmd), "rc": None, "seconds": timeout, "outcome": "timeout"})
        raise TimeoutError(f"{cmd[0]} exceeded {timeout}s")
    if log is not None: log.append({"tool": cmd[0], "cmd": " ".join(cmd), "rc": p.returncode, "seconds": round(time.time() - t, 1), "outcome": "ok" if p.returncode == 0 else "nonzero"})
    return p.returncode, p.stdout, p.stderr

def entropy_profile(p, block=65536, cap=512 << 20):
    tot = np.zeros(256); ents = []; seen = 0
    with open(p, "rb") as f:
        while seen < cap and (b := f.read(block)):
            c = np.bincount(np.frombuffer(b, np.uint8), minlength=256); tot += c; seen += len(b)
            if len(b) >= 4096: q = c[c > 0] / len(b); ents.append(float(-(q * np.log2(q)).sum()))
    q = tot[tot > 0] / max(tot.sum(), 1)
    return {"mean": float(-(q * np.log2(q)).sum()) if len(q) else 0.0, "hi": float(np.mean([e > 7.5 for e in ents])) if ents else 0.0, "truncated": seen < Path(p).stat().st_size}

PCAP = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
BIN_SIG = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa", b"\xcf\xfa\xed\xfe", b"hsqs", b"UBI#", b"\x89PNG", b"\xff\xd8\xff")

def sniff(p, should_cancel=None):
    p = Path(p); n = p.stat().st_size; head = open(p, "rb").read(65536)
    ent = entropy_profile(p) if n else {"mean": 0, "hi": 0, "truncated": False}
    d = {"size": n, "entropy": round(ent["mean"], 2), "high_entropy_share": round(ent["hi"], 2), "kind": "unknown", "detail": "", "locked": False}
    file_tool = tools.resolve_tool("file")
    if file_tool:
        try:
            d["file_cmd"] = run(
                [file_tool, "-b", str(p)], 20, should_cancel=should_cancel
            )[1].strip()[:160]
        except tools.AnalysisCancelled:
            raise
        except Exception:
            pass
    h = head
    if n == 0: d["kind"] = "empty"
    elif h.startswith(b"SQLite format 3\x00"): d["kind"] = "sqlite"
    elif h.startswith(b"btsnoop\0"): d["kind"] = "btsnoop"
    elif h[:4] in PCAP: d["kind"] = "pcap"
    elif h[:4] == b"\n\r\r\n": d["kind"] = "pcapng"
    elif h[8:12] == b".FIT": d["kind"] = "fit"
    elif h[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        d["kind"] = "archive"; d["detail"] = "zip"
        try:
            with zipfile.ZipFile(p) as z:
                members = {member.filename.lower() for member in z.infolist()}
                d["locked"] = any(i.flag_bits & 1 for i in z.infolist())
                if "xl/workbook.xml" in members and any(
                    name.startswith("xl/worksheets/sheet") and name.endswith(".xml")
                    for name in members
                ):
                    d["kind"] = "xlsx"
                    d["detail"] = "Office Open XML spreadsheet"
        except zipfile.BadZipFile: d["kind"] = "corrupt"; d["detail"] = "zip structure unreadable"
    elif h[:6] == b"7z\xbc\xaf\x27\x1c" or h[:4] == b"Rar!" or h[:2] == b"\x1f\x8b" or h[:6] == b"\xfd7zXZ\x00" or h[:3] == b"BZh" or h[257:262] == b"ustar":
        d["kind"] = "archive"; d["detail"] = "7z/rar/gzip/xz/bz2/tar"
    elif p.suffix.lower() == ".realm":
        d["kind"] = "realm"
        d["detail"] = "Realm database candidate identified by file extension"
    else:
        txt = h.decode("utf-8", "ignore"); ok = sum(c.isprintable() or c in "\r\n\t" for c in txt) / max(len(txt), 1) > .97 and b"\0" not in h
        if ok:
            s = txt.lstrip()
            first_line = next((line for line in txt.splitlines() if line.strip()), "")
            if "HealthData" in txt[:5000]: d["kind"] = "apple_xml"
            elif "<gpx" in txt[:2000]: d["kind"] = "gpx"
            elif "TrainingCenterDatabase" in txt[:2000]: d["kind"] = "tcx"
            elif s[:1] in "[{" and '"entries"' in txt and '"log"' in txt: d["kind"] = "har"
            elif s[:1] in "[{": d["kind"] = "json"
            elif (
                re.search(r"\bprevious\s+state\b", txt, re.I)
                and re.search(r"\bbond\s+state\b", txt, re.I)
            ): d["kind"] = "hw_ble_log"
            elif (
                first_line
                and first_line.count("\t") > 0
                and first_line.count("\t") >= first_line.count(",")
            ): d["kind"] = "tsv"
            elif first_line.count(",") >= 1: d["kind"] = "csv"
            else: d["kind"] = "text"
        elif any(h.startswith(s) for s in BIN_SIG): d["kind"] = "binary"
        elif ent["hi"] >= .9 and ent["mean"] > 7.5 and len(zlib.compress(h)) / max(len(h), 1) > .95:   # incompressible => compressed/encrypted-like
            d["kind"] = "opaque"
            if n % 1024 == 0: d["detail"] = "size is a multiple of 1 KiB (consistent with an encrypted page-based database, but not proof)"
        else: d["kind"] = "binary"
    return d

def sqlite_inventory(p):
    uri = f"{Path(p).resolve().as_uri()}?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True)
    try: return [(t, con.execute(f'select count(*) from "{t}"').fetchone()[0]) for (t,) in con.execute("select name from sqlite_master where type='table'")]
    finally: con.close()

def _copy_cap(src, dst, cap):
    n = 0
    while b := src.read(1 << 20):
        n += len(b)
        if n > cap: raise ValueError("extraction exceeds size cap (possible decompression bomb)")
        dst.write(b)
    return n

def safe_extract(p, dest, max_members=5000, cap=2 << 30):
    """Python-native extraction of zip/tar/gz with path-traversal and bomb guards."""
    dest = Path(dest).resolve(); dest.mkdir(parents=True, exist_ok=True); out = []; left = cap
    def put(name, src):
        nonlocal left
        t = (dest / name).resolve()
        if dest not in t.parents: return
        t.parent.mkdir(parents=True, exist_ok=True)
        with open(t, "wb") as o: left -= _copy_cap(src, o, left)
        out.append(t)
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            infos = z.infolist()
            if len(infos) > max_members: raise ValueError("archive has too many members (possible zip bomb)")
            if any(i.flag_bits & 1 for i in infos): raise PermissionError("archive is password-protected")
            for i in infos:
                if not i.is_dir():
                    with z.open(i) as s: put(i.filename, s)
    elif tarfile.is_tarfile(p):
        with tarfile.open(p) as t:
            ms = [m for m in t.getmembers() if m.isfile()]
            if len(ms) > max_members: raise ValueError("archive has too many members (possible bomb)")
            for m in ms: put(m.name, t.extractfile(m))
    elif open(p, "rb").read(2) == b"\x1f\x8b":
        with gzip.open(p) as s: put(Path(p).stem or "gunzipped", s)
    else: raise ValueError("no native extractor for this archive type")
    return out

def files_under(d): return [x for x in sorted(Path(d).rglob("*")) if x.is_file()]

def _tool_command(name):
    command = tools.resolve_tool(name)
    if command is None:
        raise FileNotFoundError(f"{name} is not installed")
    return command


def binwalk_scan(p, log, should_cancel=None):
    rc, out, _ = run([_tool_command("binwalk"), str(p)], 300, log, should_cancel)
    return [(int(m[1]), m[3].strip()) for l in out.splitlines() if (m := re.match(r"^(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.*)$", l))]

def binwalk_extract(p, outdir, log, should_cancel=None):
    cmd = [_tool_command("binwalk"), "-e", "-C", str(outdir), str(p)] + (["--run-as=root"] if hasattr(os, "getuid") and os.getuid() == 0 else [])
    run(cmd, 600, log, should_cancel); return files_under(outdir)

def unblob_extract(p, outdir, log, should_cancel=None):
    run(
        [
            _tool_command("unblob"),
            "-p",
            "1",
            "-d",
            "3",
            "-e",
            str(outdir),
            str(p),
        ],
        600,
        log,
        should_cancel,
    )
    return files_under(outdir)


def sevenzip_list(p, log, should_cancel=None):
    rc, out, err = run(
        [_tool_command("7z"), "l", "-slt", "-sccUTF-8", "-bd", str(p)],
        120,
        log,
        should_cancel,
    )
    if rc:
        raise RuntimeError(err.strip()[:500] or "7-Zip could not list the archive")
    return out

def sevenzip_extract(p, outdir, log, should_cancel=None):
    rc, out, err = run([_tool_command("7z"), "x", "-y", "-pNO_PASSWORD_SUPPLIED", f"-o{outdir}", str(p)], 600, log, should_cancel)
    if re.search(r"Wrong password|Cannot open encrypted|encrypted", out + err, re.I) and rc != 0: raise PermissionError("archive is password-protected")
    return files_under(outdir)

def pcapng_to_pcap(p, out, log, should_cancel=None):
    run([_tool_command("editcap"), "-F", "pcap", str(p), str(out)], 300, log, should_cancel); return Path(out)
