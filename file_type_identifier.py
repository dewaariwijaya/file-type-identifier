#!/usr/bin/env python3
"""Identify files by their magic bytes and flag extension/content mismatches.

Defensive triage for files you own or are authorised to inspect: a file named
``invoice.pdf`` whose bytes are actually a Windows executable is a classic
malware-delivery trick, and this tool spots it without opening or running
anything.  Everything is local -- the tool reads the first bytes of each file
(plus, for ZIP containers, the entry names) and never executes, extracts, or
uploads anything.  Python 3 standard library only.
"""

import argparse
import io
import json
import math
import os
import sys
import zipfile
from collections import Counter

# Each signature: (offset, magic bytes, type id, label, category, extensions)
# Ordered most-specific first; the first match wins.
SIGNATURES = [
    (0, b"\x89PNG\r\n\x1a\n", "png", "PNG image", "image", {".png"}),
    (0, b"\xff\xd8\xff", "jpeg", "JPEG image", "image", {".jpg", ".jpeg", ".jfif"}),
    (0, b"GIF87a", "gif", "GIF image", "image", {".gif"}),
    (0, b"GIF89a", "gif", "GIF image", "image", {".gif"}),
    (0, b"BM", "bmp", "BMP image", "image", {".bmp", ".dib"}),
    (0, b"II*\x00", "tiff", "TIFF image", "image", {".tif", ".tiff"}),
    (0, b"MM\x00*", "tiff", "TIFF image", "image", {".tif", ".tiff"}),
    (0, b"\x00\x00\x01\x00", "ico", "ICO icon", "image", {".ico"}),
    (0, b"8BPS", "psd", "Photoshop document", "image", {".psd"}),
    (0, b"%PDF-", "pdf", "PDF document", "document", {".pdf"}),
    (0, b"{\\rtf", "rtf", "RTF document", "document", {".rtf"}),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "OLE compound file (legacy Office: .doc/.xls/.ppt/.msg)",
     "document", {".doc", ".xls", ".ppt", ".msg", ".msi"}),
    (0, b"PK\x03\x04", "zip", "ZIP archive (or ZIP-based format)", "archive",
     {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".epub", ".odt", ".ods", ".odp"}),
    (0, b"PK\x05\x06", "zip", "ZIP archive (empty)", "archive", {".zip"}),
    (0, b"\x1f\x8b", "gzip", "gzip archive", "archive", {".gz", ".tgz"}),
    (0, b"BZh", "bzip2", "bzip2 archive", "archive", {".bz2"}),
    (0, b"\xfd7zXZ\x00", "xz", "XZ archive", "archive", {".xz"}),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive", "archive", {".7z"}),
    (0, b"Rar!\x1a\x07", "rar", "RAR archive", "archive", {".rar"}),
    (0, b"\x28\xb5\x2f\xfd", "zstd", "Zstandard archive", "archive", {".zst"}),
    (257, b"ustar", "tar", "tar archive", "archive", {".tar"}),
    (0, b"MZ", "pe", "Windows executable (PE/MZ)", "executable",
     {".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl"}),
    (0, b"\x7fELF", "elf", "Linux/Unix executable (ELF)", "executable", {"", ".so", ".elf", ".bin"}),
    (0, b"\xfe\xed\xfa\xce", "macho", "macOS executable (Mach-O 32-bit)", "executable", {"", ".dylib"}),
    (0, b"\xfe\xed\xfa\xcf", "macho", "macOS executable (Mach-O 64-bit)", "executable", {"", ".dylib"}),
    (0, b"\xcf\xfa\xed\xfe", "macho", "macOS executable (Mach-O 64-bit)", "executable", {"", ".dylib"}),
    (0, b"\xca\xfe\xba\xbe", "macho-fat", "macOS universal binary / Java class file", "executable",
     {"", ".class"}),
    (0, b"SQLite format 3\x00", "sqlite", "SQLite database", "database", {".sqlite", ".sqlite3", ".db"}),
    (0, b"ID3", "mp3", "MP3 audio", "audio", {".mp3"}),
    (0, b"\xff\xfb", "mp3", "MP3 audio", "audio", {".mp3"}),
    (0, b"OggS", "ogg", "Ogg media", "audio", {".ogg", ".oga", ".ogv", ".opus"}),
    (0, b"fLaC", "flac", "FLAC audio", "audio", {".flac"}),
    (0, b"\x1a\x45\xdf\xa3", "webm-mkv", "WebM/Matroska video", "video", {".webm", ".mkv"}),
]

# Extensions that look harmless to a casual reader; executable/script content
# hiding behind one of these is the dangerous mismatch.
HARMLESS_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".csv",
    ".rtf", ".odt", ".zip",
}
EXECUTABLE_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jse", ".wsf", ".msi", ".jar", ".apk", ".sh", ".hta", ".lnk",
}
# Second-to-last extensions used in double-extension tricks (invoice.pdf.exe).
DECOY_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg",
              ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rtf"}

ZIP_KINDS = [
    ("word/", "docx", "Word document (.docx, ZIP-based)", {".docx"}),
    ("xl/", "xlsx", "Excel workbook (.xlsx, ZIP-based)", {".xlsx"}),
    ("ppt/", "pptx", "PowerPoint presentation (.pptx, ZIP-based)", {".pptx"}),
    ("AndroidManifest.xml", "apk", "Android app package (.apk, ZIP-based)", {".apk"}),
    ("META-INF/MANIFEST.MF", "jar", "Java archive (.jar, ZIP-based)", {".jar"}),
    ("mimetype", "epub-odf", "EPUB / OpenDocument file (ZIP-based)",
     {".epub", ".odt", ".ods", ".odp"}),
]


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def refine_zip(data, source):
    """Look at ZIP entry names to tell .docx/.xlsx/.jar/... apart.

    ``source`` is a path or None (built-in sample bytes).  Only entry names
    are read; nothing is extracted.
    """
    try:
        handle = zipfile.ZipFile(source if source else io.BytesIO(data))
        names = handle.namelist()
    except (zipfile.BadZipFile, OSError):
        return None
    for prefix, type_id, label, exts in ZIP_KINDS:
        if any(name == prefix or name.startswith(prefix) for name in names):
            return type_id, label, "document" if type_id in ("docx", "xlsx", "pptx") else "archive", exts
    return None


def detect_text(data):
    """Classify text-like content; return (type id, label, extensions) or None."""
    sample = data[:8192]
    if b"\x00" in sample:
        return None
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = sample.decode("latin-1")
        except UnicodeDecodeError:
            return None
    if not text.strip():
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if printable / len(text) < 0.95:
        return None
    stripped = text.lstrip("\ufeff \t\r\n")
    lower = stripped.lower()
    if stripped.startswith("#!"):
        return "script", "Script with shebang line", {".sh", ".py", ".pl", ".rb", ""}
    if stripped.startswith("-----BEGIN ") and "-----" in stripped:
        return "pem", "PEM-encoded key/certificate (text)", {".pem", ".crt", ".key", ".cer"}
    if lower.startswith("<!doctype html") or lower.startswith("<html"):
        return "html", "HTML page (text)", {".html", ".htm"}
    if stripped.startswith("<?xml"):
        return "xml", "XML document (text)", {".xml", ".svg", ".rss", ".atom"}
    if stripped.startswith("<svg"):
        return "svg", "SVG image (XML text)", {".svg"}
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            json.loads(text)
            return "json", "JSON data (text)", {".json"}
        except (ValueError, RecursionError):
            pass  # may just be a truncated sample of a larger JSON file
    return "text", "Plain text", {
        ".txt", ".log", ".md", ".csv", ".tsv", ".ini", ".cfg", ".conf", ".yaml",
        ".yml", ".toml", ".py", ".js", ".ts", ".java", ".c", ".h", ".cpp",
        ".hpp", ".cs", ".rs", ".go", ".rb", ".php", ".css", ".sh", ".bat",
        ".ps1", ".sql", ".env", ".gitignore", "",
    }


def identify(name, data, source=None, size=None):
    """Return a result dict for one file's bytes."""
    base = os.path.basename(name)
    ext = os.path.splitext(base)[1].lower()
    findings = []  # (severity, message)

    # Filename tricks, checked regardless of content.
    if "\u202e" in base or "\u202d" in base:
        findings.append(("high", "filename contains a Unicode right-to-left override "
                                 "character, which can disguise the real extension"))
    stem, _, _ = base.rpartition(".")
    inner_ext = os.path.splitext(stem)[1].lower() if stem else ""
    if inner_ext in DECOY_EXTS and ext in EXECUTABLE_EXTS:
        findings.append(("high", f"double extension '{inner_ext}{ext}': the name looks like a "
                                 f"{inner_ext} file but it is really a {ext} file"))
    if base != base.strip() or base.endswith("."):
        findings.append(("medium", "filename has trailing spaces/dots, which Windows strips "
                                   "-- the displayed name may not be the real one"))

    if size == 0 or not data:
        return {"name": name, "size": 0, "extension": ext or "(none)",
                "detected": "empty", "label": "Empty file (0 bytes)",
                "category": "empty", "entropy": 0.0,
                "findings": findings + [("info", "file is empty")]}

    detected = label = category = None
    expected_exts = set()
    # Container formats that need more than a prefix check.
    if data[:4] == b"RIFF" and len(data) >= 12:
        kind = data[8:12]
        if kind == b"WAVE":
            detected, label, category, expected_exts = "wav", "WAV audio", "audio", {".wav"}
        elif kind == b"WEBP":
            detected, label, category, expected_exts = "webp", "WebP image", "image", {".webp"}
        elif kind == b"AVI ":
            detected, label, category, expected_exts = "avi", "AVI video", "video", {".avi"}
    if detected is None and len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("ascii", "replace").strip()
        detected, category = "mp4", "video"
        label = f"MP4/MOV-family video (ftyp brand {brand!r})"
        expected_exts = {".mp4", ".mov", ".m4v", ".m4a", ".3gp"}
    if detected is None:
        for offset, magic, type_id, sig_label, sig_category, exts in SIGNATURES:
            if data[offset:offset + len(magic)] == magic:
                detected, label, category, expected_exts = type_id, sig_label, sig_category, exts
                break
    if detected == "zip":
        refined = refine_zip(data, source)
        if refined:
            detected, label, category, expected_exts = refined
        else:
            findings.append(("info", "ZIP container: could be a plain .zip or a ZIP-based format "
                                     "(.docx/.xlsx/.jar/.apk/.epub); entry names did not settle it"))
    if detected is None:
        text_kind = detect_text(data)
        if text_kind:
            detected, label, expected_exts = text_kind
            category = "script" if detected == "script" else "text"
    entropy = round(shannon_entropy(data[:65536]), 2)
    if detected is None:
        detected, label, category = "unknown", "Unknown binary data", "unknown"
        findings.append(("info", "no known signature matched"))
        if entropy >= 7.5:
            findings.append(("info", f"high entropy ({entropy} bits/byte) in the sampled bytes: "
                                     "consistent with compressed, encrypted, or packed content"))

    # Extension vs content.
    if ext and expected_exts and ext not in expected_exts:
        if category in ("executable", "script") and ext in HARMLESS_EXTS:
            findings.append(("high", f"extension/content mismatch: named '{ext}' but the bytes are "
                                     f"{label} -- a classic disguised-executable pattern; "
                                     "do not open it"))
        elif category == "archive" and ext in HARMLESS_EXTS - {".zip"}:
            findings.append(("medium", f"extension/content mismatch: named '{ext}' but the bytes are "
                                       f"{label} -- archives can hide anything; inspect before opening"))
        else:
            findings.append(("medium", f"extension/content mismatch: named '{ext}' but the bytes are "
                                       f"{label} (expected one of: "
                                       f"{', '.join(sorted(e for e in expected_exts if e)) or 'no extension'})"))
    elif not ext and category in ("executable", "script"):
        findings.append(("info", f"no extension, but the bytes are {label}"))

    return {"name": name, "size": size if size is not None else len(data),
            "extension": ext or "(none)", "detected": detected, "label": label,
            "category": category, "entropy": entropy, "findings": findings}


def read_file(path):
    with open(path, "rb") as handle:
        data = handle.read(262144)
    return data, os.path.getsize(path)


def collect(paths, recursive):
    files = []
    for path in paths:
        if os.path.isdir(path):
            if not recursive:
                raise ValueError(f"{path} is a directory; pass --recursive to scan it")
            for root, _dirs, names in os.walk(path):
                for name in sorted(names):
                    files.append(os.path.join(root, name))
        else:
            files.append(path)
    return files


# Built-in offline samples: synthetic headers, nothing real or runnable.
SAMPLES = [
    ("holiday-photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 64),
    ("invoice.pdf", b"MZ" + b"\x90" * 126 + b"PE\x00\x00" + b"\x00" * 64),
    ("report.pdf.exe", b"MZ" + b"\x90" * 126 + b"PE\x00\x00" + b"\x00" * 64),
    ("notes.txt", b"Meeting notes: rotate the backup keys on Friday.\n"),
    ("backup.zip", b"PK\x03\x04" + b"\x14\x00" + b"\x00" * 64),
    ("mystery.bin", bytes(range(256)) * 4),
]
SAMPLES_CLEAN = [
    ("holiday-photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 64),
    ("quarterly-report.pdf", b"%PDF-1.7\n" + b"%\xe2\xe3\xcf\xd3\n" + b"1 0 obj\n"),
    ("notes.txt", b"Meeting notes: rotate the backup keys on Friday.\n"),
]


def plural(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def report(results, title):
    lines = [title, "=" * len(title), ""]
    counts = Counter()
    for result in results:
        lines.append(f"{result['name']}  ({result['size']} bytes)")
        lines.append(f"  extension: {result['extension']}   detected: {result['label']}")
        lines.append(f"  category: {result['category']}   entropy (sampled): "
                     f"{result['entropy']} bits/byte")
        for severity, message in result["findings"]:
            counts[severity] += 1
            lines.append(f"  [{severity.upper()}] {message}")
        lines.append("")
    summary = ", ".join(f"{counts[s]} {s}" for s in ("high", "medium", "low", "info") if counts[s])
    lines.append(f"Summary: {plural(len(results), 'file')} checked"
                 + (f"; findings: {summary}" if summary else "; no findings"))
    if counts["high"] or counts["medium"]:
        lines.append("Verdict: REVIEW -- at least one file is not what its name claims.")
    else:
        lines.append("Verdict: OK -- every file's content matches its name.")
    return "\n".join(lines), counts


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Identify files by magic bytes and flag extension/content "
                    "mismatches (local only; nothing is executed or uploaded).")
    parser.add_argument("paths", nargs="*", help="files to identify")
    parser.add_argument("--recursive", action="store_true",
                        help="scan directories recursively")
    parser.add_argument("--sample", action="store_true",
                        help="run the built-in offline sample set (includes a disguised executable)")
    parser.add_argument("--sample-clean", action="store_true",
                        help="run the built-in clean sample set")
    parser.add_argument("--json", action="store_true", help="machine-readable JSON output")
    args = parser.parse_args(argv)

    modes = sum([bool(args.paths), args.sample, args.sample_clean])
    if modes != 1:
        parser.error("give file paths, or exactly one of --sample / --sample-clean")

    if args.sample or args.sample_clean:
        samples = SAMPLES if args.sample else SAMPLES_CLEAN
        results = [identify(name, data) for name, data in samples]
        title = "File type report for built-in sample" + ("" if args.sample else " (clean)")
    else:
        try:
            files = collect(args.paths, args.recursive)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        results = []
        for path in files:
            try:
                data, size = read_file(path)
            except OSError as exc:
                print(f"error: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
                return 2
            results.append(identify(path, data, source=path, size=size))
        title = "File type report"

    if args.json:
        payload = []
        for result in results:
            entry = dict(result)
            entry["findings"] = [{"severity": s, "message": m} for s, m in result["findings"]]
            payload.append(entry)
        print(json.dumps(payload, indent=2))
        counts = Counter(s for r in results for s, _ in r["findings"])
    else:
        text, counts = report(results, title)
        print(text)
    return 1 if counts["high"] or counts["medium"] else 0


if __name__ == "__main__":
    sys.exit(main())
