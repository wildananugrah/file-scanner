"""Writes a hand-picked set of the test samples to examples/files/ for trying filescan by hand.

All files are harmless; the "attacks" only imitate what the scanner looks for. Samples that
antivirus on the Mac may flag (EICAR, PHP webshell text) are left out on purpose.

    docker run --rm -v "$PWD:/w" -w /w python:3.13-slim sh -c \
      "pip -q install python-docx openpyxl pillow 'pypdf<7' reportlab && python examples/make-example-files.py"
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tests"))
from samples import CASES  # noqa: E402

PICK = [
    # ALLOW -> clean/
    "ok.pdf", "ok.docx", "ok.xlsx", "ok.png", "ok.jpg", "web link.docx",
    # REVIEW -> rejected/ (nobody has cleared it yet)
    "javascript.pdf", "password.pdf", "attachment.pdf", "remote image.docx",
    # BLOCK -> rejected/
    "exe renamed.pdf", "report.exe.pdf", "png named.jpg", "macro.docx", "script link.docx",
    "remote template.docx", "pdf plus zip.pdf", "truncated.png", "empty.pdf", "page.html",
]

out = pathlib.Path(__file__).resolve().parent / "files"
out.mkdir(exist_ok=True)
rows = []
for name in PICK:
    data, verdict, reason = CASES[name]
    (out / name).write_bytes(data)
    rows.append(f"| `{name}` | {verdict} | {reason or '-'} |")

(out / "README.md").write_text(
    "# Example files\n\nHarmless files for trying filescan; the attacks are only imitations.\n"
    "Copy them into `data/inbox/` and call `GET http://127.0.0.1:8080/scan`, or `docker compose cp`\n"
    "them into `incoming/`. Made by `examples/make-example-files.py`.\n\n"
    "| File | Expected verdict | Reason code |\n|---|---|---|\n" + "\n".join(rows) + "\n"
)
print(f"wrote {len(PICK)} files to {out}")
