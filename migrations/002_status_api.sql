-- Tables, views and role for `filescan api`:
--   GET /scan                         sends the inbox to a folder's incoming/, records a scan batch
--   GET /scan/{job_id}                progress of that batch
--   GET /scan/result?filename=NAME    lookup by file name
BEGIN;
SET LOCAL search_path = filescan;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'filescan_api') THEN CREATE ROLE filescan_api NOLOGIN; END IF;
END $$;

-- Every job, including ones still waiting to be scanned (verdict NULL).
CREATE OR REPLACE VIEW file_status AS
SELECT j.id AS job_id, p.code AS path_code, j.source_name, j.stored_name, j.status,
       r.verdict, r.reasons, r.detected_type, j.sha256, j.source_size AS size_bytes,
       j.created_at, r.scanned_at
FROM scan_job j
JOIN scan_path p ON p.id = j.path_id
LEFT JOIN scan_result r ON r.job_id = j.id;

-- Folders of the active config, so the API writes only where the scanner is looking.
CREATE OR REPLACE VIEW api_scan_path AS
SELECT (p->>'id')::bigint AS id, p->>'code' AS code, p->>'incoming_path' AS incoming_path
FROM (SELECT snapshot FROM config_version WHERE status = 'active' ORDER BY version DESC LIMIT 1) c,
     jsonb_array_elements(c.snapshot) p
WHERE (p->>'enabled')::boolean;

-- One row per GET /scan; its id is the job id the caller gets back.
CREATE TABLE IF NOT EXISTS scan_batch (
  id         uuid PRIMARY KEY,
  path_id    bigint NOT NULL REFERENCES scan_path(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Each file the batch sent. size and mtime identify it in incoming/ the same way the scanner
-- does (scan_job.source_size, source_mtime_ns); both NULL when sending failed.
CREATE TABLE IF NOT EXISTS scan_batch_file (
  batch_id   uuid NOT NULL REFERENCES scan_batch(id),
  file_name  text NOT NULL,
  size_bytes bigint,
  mtime_ns   bigint,
  error      text,
  PRIMARY KEY (batch_id, file_name)
);

CREATE INDEX IF NOT EXISTS scan_job_name ON scan_job (path_id, source_name_raw);

-- status: failed_to_send | waiting (scanner has not seen it yet) | queued | scanning | publishing
--         | done | cancelled
CREATE OR REPLACE VIEW scan_batch_progress AS
SELECT f.batch_id, f.file_name, j.id AS file_job_id, j.stored_name,
       CASE WHEN f.error IS NOT NULL THEN 'failed_to_send' ELSE coalesce(j.status, 'waiting') END AS status,
       r.verdict, r.reasons, r.scanned_at, f.error
FROM scan_batch_file f
JOIN scan_batch b ON b.id = f.batch_id
LEFT JOIN LATERAL (
  SELECT * FROM scan_job j
  WHERE j.path_id = b.path_id AND j.source_name_raw = convert_to(f.file_name, 'UTF8')
    AND j.source_size = f.size_bytes AND j.source_mtime_ns = f.mtime_ns
  ORDER BY j.created_at DESC LIMIT 1) j ON true
LEFT JOIN scan_result r ON r.job_id = j.id;

GRANT USAGE ON SCHEMA filescan TO filescan_api;
GRANT SELECT ON file_status, api_scan_path, scan_batch_progress TO filescan_api, filescan_admin;
GRANT SELECT, INSERT ON scan_batch, scan_batch_file TO filescan_api;
GRANT SELECT ON scan_batch, scan_batch_file TO filescan_admin;
COMMIT;
