# file-type-identifier

Identify files by their magic bytes and flag extension/content mismatches — Python 3 standard library only, no installs.

A file's extension is just part of its name; anyone can rename `malware.exe` to `invoice.pdf`. The first bytes of the file, though, follow the real format's rules — PNG files start with a fixed 8-byte signature, Windows executables with `MZ`, PDFs with `%PDF-`, and so on. This tool reads those magic bytes, works out what each file actually is, and flags the mismatches that matter for defensive triage:

- **executable or script content hiding behind a harmless extension** (`invoice.pdf` that is really a Windows PE, `readme.txt` that is really a shell script) — high severity
- **double extensions** (`report.pdf.exe`, which Windows may display as `report.pdf`)
- **Unicode right-to-left override characters** in the filename, which can visually disguise the real extension
- **archives wearing document/image names** (a `.jpg` that is really gzip/ZIP)
- any other extension/content mismatch, plus empty files and unknown binary data
- ZIP containers are refined by their entry names, so `.docx`, `.xlsx`, `.pptx`, `.jar`, `.apk`, and EPUB/OpenDocument files are told apart from plain `.zip`
- sampled Shannon entropy is reported, and unknown high-entropy data (consistent with compressed, encrypted, or packed content) is noted

Recognised signatures include PNG, JPEG, GIF, BMP, TIFF, ICO, PSD, WebP, PDF, RTF, legacy Office (OLE), ZIP, gzip, bzip2, XZ, 7-Zip, RAR, Zstandard, tar, Windows PE, ELF, Mach-O, SQLite, MP3, Ogg, FLAC, WAV, AVI, MP4/MOV-family, and WebM/Matroska, plus text kinds (plain text, HTML, XML, SVG, JSON, PEM, shebang scripts).

Everything is local: the tool reads the first bytes of each file (and ZIP entry names — nothing is extracted), and never executes, opens with another program, or uploads anything.

## Usage

```bash
# Identify one or more files
python3 file_type_identifier.py invoice.pdf photo.jpg

# Scan a whole folder (e.g. your Downloads) recursively
python3 file_type_identifier.py --recursive ~/Downloads

# Built-in offline samples: one set with a disguised executable, one clean
python3 file_type_identifier.py --sample
python3 file_type_identifier.py --sample-clean

# Generate harmless synthetic sample files, then scan them
python3 samples/make_samples.py
python3 file_type_identifier.py --recursive samples/generated

# Machine-readable output
python3 file_type_identifier.py --sample --json
```

Exit codes: `0` = every file matches its name, `1` = high/medium findings, `2` = usage error or unreadable file.

## Example

`--sample` output:

```
File type report for built-in sample
====================================

holiday-photo.png  (72 bytes)
  extension: .png   detected: PNG image
  category: image   entropy (sampled): 0.81 bits/byte

invoice.pdf  (196 bytes)
  extension: .pdf   detected: Windows executable (PE/MZ)
  category: executable   entropy (sampled): 1.09 bits/byte
  [HIGH] extension/content mismatch: named '.pdf' but the bytes are Windows executable (PE/MZ) -- a classic disguised-executable pattern; do not open it

report.pdf.exe  (196 bytes)
  extension: .exe   detected: Windows executable (PE/MZ)
  category: executable   entropy (sampled): 1.09 bits/byte
  [HIGH] double extension '.pdf.exe': the name looks like a .pdf file but it is really a .exe file

notes.txt  (49 bytes)
  extension: .txt   detected: Plain text
  category: text   entropy (sampled): 4.17 bits/byte

backup.zip  (70 bytes)
  extension: .zip   detected: ZIP archive (or ZIP-based format)
  category: archive   entropy (sampled): 0.54 bits/byte
  [INFO] ZIP container: could be a plain .zip or a ZIP-based format (.docx/.xlsx/.jar/.apk/.epub); entry names did not settle it

mystery.bin  (1024 bytes)
  extension: .bin   detected: Unknown binary data
  category: unknown   entropy (sampled): 8.0 bits/byte
  [INFO] no known signature matched
  [INFO] high entropy (8.0 bits/byte) in the sampled bytes: consistent with compressed, encrypted, or packed content

Summary: 6 files checked; findings: 2 high, 3 info
Verdict: REVIEW -- at least one file is not what its name claims.
```

## What this tool cannot tell you

- A matching extension does **not** mean a file is safe. A real PDF or `.docx` can still carry malicious macros, exploits, or embedded objects — this tool checks identity, not safety. Keep your antivirus and document readers up to date.
- Signatures can be forged: a file can start with a PNG header and still contain something else later (polyglot files). Magic bytes are a first triage step, not a verdict.
- Some formats share containers (all ZIP-based formats above) or have no magic bytes at all (plain text, CSV, many config files), so those identifications are best-effort.
- Entropy is sampled from the first 64 KiB only; a large file with a plain header and packed payload will read low.

If a file you received is flagged, do not open it "to check". Delete it, or hand it to your IT/security team or a reputable multi-engine scanner through your organisation's approved route.

## Authorised use only

Use this tool on files you own or are authorised to inspect — your own downloads, attachments sent to you, or systems you administer. It is a defensive triage aid: it does not execute, extract, or modify the files it checks, and it must not be used to disguise files or to evade security controls. Identifying a mismatch is a reason to stop and escalate, not a licence to open the file anyway.

## License

MIT — see [LICENSE](LICENSE).
