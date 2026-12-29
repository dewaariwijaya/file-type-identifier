#!/usr/bin/env python3
"""Generate harmless synthetic sample files for file_type_identifier.py.

The "executable" samples are just an MZ header plus padding -- they are not
runnable programs.  Files are written to samples/generated/ by default.

Usage: python3 samples/make_samples.py [output-dir]
Then:  python3 file_type_identifier.py --recursive samples/generated
"""

import os
import sys
import zipfile


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "generated")
    os.makedirs(out, exist_ok=True)

    files = {
        "holiday-photo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,
        "quarterly-report.pdf": b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n",
        # Disguised: an executable header wearing a .pdf name (not runnable).
        "invoice.pdf": b"MZ" + b"\x90" * 126 + b"PE\x00\x00" + b"\x00" * 64,
        "notes.txt": b"Meeting notes: rotate the backup keys on Friday.\n",
        "empty.txt": b"",
    }
    for name, data in files.items():
        with open(os.path.join(out, name), "wb") as handle:
            handle.write(data)

    # A real ZIP-based Word document skeleton, so the .docx refinement runs.
    with zipfile.ZipFile(os.path.join(out, "letter.docx"), "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<w:document/>")

    print(f"Wrote {len(files) + 1} sample files to {out}")


if __name__ == "__main__":
    main()
