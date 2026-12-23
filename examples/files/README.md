# Example files

Harmless files for trying filescan; the attacks are only imitations.
Copy them into `data/inbox/` and call `GET http://127.0.0.1:8080/scan`, or `docker compose cp`
them into `incoming/`. Made by `examples/make-example-files.py`.

| File | Expected verdict | Reason code |
|---|---|---|
| `ok.pdf` | ALLOW | - |
| `ok.docx` | ALLOW | - |
| `ok.xlsx` | ALLOW | - |
| `ok.png` | ALLOW | - |
| `ok.jpg` | ALLOW | - |
| `web link.docx` | ALLOW | - |
| `javascript.pdf` | REVIEW | PDF_JAVASCRIPT |
| `password.pdf` | REVIEW | PASSWORD_PROTECTED |
| `attachment.pdf` | REVIEW | PDF_EMBEDDED_FILE |
| `remote image.docx` | REVIEW | EXTERNAL_REFERENCE |
| `exe renamed.pdf` | BLOCK | TYPE_MISMATCH |
| `report.exe.pdf` | BLOCK | DOUBLE_EXTENSION |
| `png named.jpg` | BLOCK | TYPE_MISMATCH |
| `macro.docx` | BLOCK | OFFICE_MACRO |
| `script link.docx` | BLOCK | DANGEROUS_LINK |
| `remote template.docx` | BLOCK | REMOTE_CONTENT |
| `pdf plus zip.pdf` | BLOCK | HIDDEN_FILE_APPENDED |
| `truncated.png` | BLOCK | MALFORMED_IMAGE |
| `empty.pdf` | BLOCK | EMPTY_FILE |
| `page.html` | BLOCK | TYPE_NOT_ALLOWED |
