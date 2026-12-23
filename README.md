# filescan

Checks uploaded files before your app uses them. It watches the folders listed in
PostgreSQL, scans each new file in a locked-down process, stores the result, and moves the
file to `clean/` or `rejected/`.

    incoming/ -> private copy -> sandboxed worker -> result in DB -> clean/ or rejected/

**A clean result means no known problem was found. It does not prove a file is safe.**

## Try it

    docker compose up --build -d
    docker compose cp some.pdf filescan:/data/uploads/demo/incoming/
    docker compose exec db psql -U postgres -c "SELECT * FROM filescan.clean_file"
    docker compose logs -f filescan

On a Mac, folders shared from the Mac into Docker count as network storage. If you mount one
instead of the demo volume, set its storage to `network`.

Check one file without a database (Linux): `RULES_DIR=rules filescan scan some.pdf`

## Configure folders

Edit `filescan.scan_path`, then publish. Nothing changes until you publish.

    INSERT INTO filescan.scan_path
      (code, incoming_path, incoming_storage, clean_path, rejected_path, output_storage)
    VALUES
      ('kyc', '/data/uploads/nas/kyc/in', 'network',
              '/data/uploads/kyc/clean', '/data/uploads/kyc/rejected', 'local');
    SELECT filescan.publish_config();
    SELECT version, status, error FROM filescan.config_version ORDER BY version DESC LIMIT 1;

Within `CONFIG_POLL_SECS` the app validates the new version. If it is valid, running scans
finish and the app restarts. If not, the version is marked `invalid` with the reason and the
app keeps the old one.

| Column | Meaning |
|---|---|
| `incoming_storage`, `output_storage` | `local` or `network`. `output_storage` covers clean and rejected |
| `allowed_types` | any of pdf, docx, xlsx, jpg, png |
| `max_size_bytes` | default 20 MB, capped by `MAX_FILE_BYTES` |
| `parallel_scans` | threads for this folder |
| `use_clamav` | also ask ClamAV; needs `CLAMD_ADDR` |
| `settle_seconds` | a file must stay unchanged this long. Default: local 2, network 10 |
| `poll_seconds` | full folder check. Default: local 60 (plus file events), network 10 |
| `enabled` | set false to stop a folder; rows with scan history cannot be deleted |

**Network shares** are mounted by the operating system or Kubernetes, not by this app. If a
share is missing, that folder pauses, `scan_path_status` shows `unavailable`, and the other
folders continue. In a container, a new folder also needs its volume mounted.
Keep `settle_seconds` above the share's attribute cache time (NFS `acregmax`, up to 60 s by
default), or have senders use the rename method below.

## Rules for the apps around it

- **Sender:** upload as `name.pdf.part`, then rename to `name.pdf`. Names starting with `.`
  or ending in `.part`, `.tmp`, `.filepart` or `.crdownload` are ignored. Subfolders are not scanned.
- **Consumer:** read `filescan.clean_file` and open `file_path`. Do not list the folder.
  Files have random names; `original_name` is only for display. Compare `sha256` for important files.
- **Folder permissions:** senders write only to `incoming/`. Only the scanner writes to
  `clean/` and `rejected/`. For local folders, give `clean/` the consumer's group and set the
  setgid bit (`chmod 2750`); clean files are created with mode 0640.

## Results

`scan_result.verdict` is `ALLOW`, `REVIEW` or `BLOCK`; `reasons` lists every finding.
REVIEW files (PDF JavaScript, password protection, attachments, external links) also go to
`rejected/`, because nobody has cleared them yet. Any crash, timeout, missing ClamAV or lost
database keeps the file out of `clean/`. A file that breaks the worker `MAX_ATTEMPTS` times is blocked.

## API

`filescan api` (the `api` service in docker-compose, port 8080) starts scans and reports results.
Set its key first: `cp .env.example .env` and put a long random value in `API_KEY`
(`openssl rand -hex 32`). docker compose reads `.env` and will not start without it.

    H="Authorization: Bearer $API_KEY"
    curl -H "$H" http://127.0.0.1:8080/scan                 # send every file in ./data/inbox
    {"job_id":"24a0b3bf-...","files":20,"sent":[...],"failed":[],"progress":"/scan/24a0b3bf-..."}
    curl -H "$H" http://127.0.0.1:8080/scan/24a0b3bf-...    # progress of that job
    curl -H "$H" 'http://127.0.0.1:8080/scan/result?filename=report.pdf'

- `GET /scan` (or POST) copies each inbox file into the folder's `incoming/` the sender way
  (`.part`, then rename) and removes it from the inbox. Names the scanner ignores stay in the
  inbox. An empty inbox returns `job_id: null`. The folder is `API_PATH_CODE` (default `demo`).
- `GET /scan/{job_id}` returns `status` (`running` or `finished`), `progress_percent`, counts
  per state and verdict, and each file with its `status`: `waiting` (not picked up yet),
  `queued`, `scanning`, `publishing`, `done`, `cancelled` or `failed_to_send`.
- `GET /scan/result?filename=` matches part of the original or stored name, ignoring case;
  `limit` (default 100, max 1000) keeps the newest matches. `GET /health` checks the database.

Every route except `/health` needs the `Authorization: Bearer` header; otherwise it answers 401.
The key comes from `API_KEY` or `API_KEY_FILE` (at least 16 characters). Without one the API
does not start. Use HTTPS in front of it outside your own machine, since the key is sent with
each request. It logs in to the database with the `filescan_api` role (`migrations/002_status_api.sql`).

## Database logins

| Role | For | Can |
|---|---|---|
| `filescan_app` | scanner | read published config, write jobs and results |
| `filescan_admin` | operators | edit folders, publish, read everything |
| `filescan_consumer` | your app | read `clean_file` only |
| `filescan_api` | `filescan api` | record scan jobs, read `file_status` and job progress |

Create one login per use: `CREATE ROLE scanner LOGIN PASSWORD '...' IN ROLE filescan_app;`
Folder edits are logged in `scan_path_audit` with the login name, so give each operator their own.

## Environment

| Variable | Default |
|---|---|
| `DATABASE_URL` or `DATABASE_URL_FILE` | required; use `sslmode=require` (the certificate is verified) |
| `DB_CA_FILE` | extra CA certificate for the database |
| `ALLOWED_ROOTS` | `/data/uploads`; colon-separated. Database config cannot go outside these |
| `WORK_DIR` | `/var/lib/filescan`; local disk, one per instance |
| `RULES_DIR` | `/etc/filescan/rules` |
| `CLAMD_ADDR` | none; `host:3310` or `unix:/path` |
| `MAX_FILE_BYTES` | 104857600 |
| `MAX_PARALLEL_SCANS`, `WORKER_MEMORY_MB` | CPU count, 1024. Memory ceiling is roughly their product |
| `SCAN_TIMEOUT_SECS`, `MAX_ATTEMPTS` | 60, 3 |
| `CONFIG_POLL_SECS`, `SHUTDOWN_GRACE_SECS`, `LEASE_SECS` | 10, 90, 900 |
| `INSTANCE` | host name |

If you use ClamAV, turn on `AlertExceedsMax` in clamd.conf; otherwise it reports files above its
own scan limits as clean. Set `StreamMaxLength` above your `max_size_bytes`.

## Scan rules

Put `.yar` files in `RULES_DIR`. A change is compiled first; if it works, the app restarts.
`rules/starter.yar` is a small starter set, not full malware coverage. `rules_version` is
stored with each result, but older files are not rescanned automatically.

## Safety design

- The worker has no network, cannot open files or start programs, and has memory and time limits.
  The app tests this at startup and refuses to run if it does not hold.
- The main process never parses file contents. Landlock limits its writes to `ALLOWED_ROOTS` and `WORK_DIR`.
- What is scanned is a private copy, and that copy is what gets delivered.

## Tests

    pip install python-docx openpyxl reportlab pillow pypdf cryptography psycopg2-binary
    python3 tests/test_checks.py          # sample files and damaged input
    sudo python3 tests/test_e2e.py        # needs PostgreSQL server binaries and bindfs
