-- filescan schema (PostgreSQL 14+). Run as the database owner.
-- Create the three login-less roles first if your DBA manages roles separately.
BEGIN;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'filescan_app')      THEN CREATE ROLE filescan_app NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'filescan_admin')    THEN CREATE ROLE filescan_admin NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'filescan_consumer') THEN CREATE ROLE filescan_consumer NOLOGIN; END IF;
END $$;

CREATE SCHEMA filescan;
SET LOCAL search_path = filescan, pg_temp;

-- ---------------------------------------------------------------- config ----
-- Editing this table changes nothing by itself. Call publish_config() to apply.
CREATE TABLE scan_path (
  id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code             text NOT NULL UNIQUE CHECK (code ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
  incoming_path    text NOT NULL,
  incoming_storage text NOT NULL DEFAULT 'local' CHECK (incoming_storage IN ('local','network')),
  clean_path       text NOT NULL,
  rejected_path    text NOT NULL,
  output_storage   text NOT NULL DEFAULT 'local' CHECK (output_storage IN ('local','network')),
  allowed_types    text[] NOT NULL DEFAULT '{pdf,docx,xlsx,jpg,png}'
                   CHECK (cardinality(allowed_types) > 0
                          AND allowed_types <@ '{pdf,docx,xlsx,jpg,png}'::text[]),
  max_size_bytes   bigint NOT NULL DEFAULT 20971520 CHECK (max_size_bytes > 0),
  use_clamav       boolean NOT NULL DEFAULT false,
  parallel_scans   int NOT NULL DEFAULT 1 CHECK (parallel_scans BETWEEN 1 AND 16),
  -- NULL = default for the storage type (local: 60 s / 2 s, network: 10 s / 10 s)
  poll_seconds     int CHECK (poll_seconds BETWEEN 1 AND 3600),
  settle_seconds   int CHECK (settle_seconds BETWEEN 1 AND 3600),
  enabled          boolean NOT NULL DEFAULT true
);

CREATE TABLE scan_path_audit (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  changed_at timestamptz NOT NULL DEFAULT now(),
  changed_by text NOT NULL DEFAULT session_user,
  operation  text NOT NULL,
  old_row    jsonb,
  new_row    jsonb
);

CREATE FUNCTION audit_scan_path() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = filescan, pg_temp AS $$
BEGIN
  INSERT INTO scan_path_audit (operation, old_row, new_row)
  VALUES (TG_OP,
          CASE WHEN TG_OP <> 'INSERT' THEN to_jsonb(OLD) END,
          CASE WHEN TG_OP <> 'DELETE' THEN to_jsonb(NEW) END);
  RETURN NULL;
END $$;
CREATE TRIGGER scan_path_audit AFTER INSERT OR UPDATE OR DELETE ON scan_path
  FOR EACH ROW EXECUTE FUNCTION audit_scan_path();

-- Each published version keeps its own snapshot, so half-finished edits to
-- scan_path are never picked up and every past config can be inspected.
CREATE TABLE config_version (
  version      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  status       text NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending','active','superseded','invalid')),
  snapshot     jsonb NOT NULL,
  changed_by   text NOT NULL,
  changed_at   timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  error        text
);

CREATE FUNCTION publish_config() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = filescan, pg_temp AS $$
DECLARE v bigint;
BEGIN
  LOCK TABLE config_version IN SHARE ROW EXCLUSIVE MODE;
  INSERT INTO config_version (snapshot, changed_by)
  SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY p.id), '[]'::jsonb), session_user
  FROM scan_path p WHERE p.enabled
  RETURNING version INTO v;
  RETURN v;
END $$;

-- Live health of each folder, written by the scanner.
CREATE TABLE scan_path_status (
  path_id    bigint NOT NULL,
  instance   text NOT NULL,
  state      text NOT NULL CHECK (state IN ('ok','unavailable')),
  message    text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (path_id, instance)
);

CREATE TABLE known_bad_hash (
  sha256   text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  note     text,
  added_at timestamptz NOT NULL DEFAULT now()
);

-- ------------------------------------------------------- jobs and results ----
CREATE TABLE scan_job (
  id              uuid PRIMARY KEY,
  path_id         bigint NOT NULL REFERENCES scan_path(id),
  config_version  bigint NOT NULL REFERENCES config_version(version),
  source_name     text NOT NULL,          -- display name
  source_name_raw bytea NOT NULL,         -- exact bytes on disk
  source_size     bigint NOT NULL,
  source_mtime_ns bigint NOT NULL,
  sha256          text,
  stored_name     text,                   -- random name in clean/ or rejected/
  status          text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued','scanning','publishing','done','cancelled')),
  attempts        int NOT NULL DEFAULT 0, -- scanner crashes/timeouts only
  lock_token      uuid,
  locked_until    timestamptz,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz
);
-- One live job per file, even with several scanner instances.
CREATE UNIQUE INDEX scan_job_live ON scan_job (path_id, source_name_raw)
  WHERE status IN ('queued','scanning','publishing');
CREATE INDEX scan_job_queue ON scan_job (path_id, next_attempt_at)
  WHERE status IN ('queued','scanning','publishing');
CREATE INDEX scan_job_sha ON scan_job (sha256);

CREATE TABLE scan_result (
  job_id         uuid PRIMARY KEY REFERENCES scan_job(id),
  verdict        text NOT NULL CHECK (verdict IN ('ALLOW','REVIEW','BLOCK')),
  reasons        jsonb NOT NULL DEFAULT '[]',
  detected_type  text,
  engine_version text NOT NULL,
  rules_version  text NOT NULL,
  clamav_version text,
  duration_ms    bigint NOT NULL,
  scanned_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scan_result_time ON scan_result (scanned_at);

-- What your application reads. A file is listed only after it is in clean/.
CREATE VIEW clean_file AS
SELECT j.id AS job_id, p->>'code' AS path_code, j.source_name AS original_name,
       (p->>'clean_path') || '/' || j.stored_name AS file_path,
       j.sha256, j.source_size AS size_bytes, r.scanned_at, r.rules_version
FROM scan_job j
JOIN scan_result r ON r.job_id = j.id
JOIN config_version c ON c.version = j.config_version
CROSS JOIN LATERAL jsonb_array_elements(c.snapshot) p
WHERE j.status = 'done' AND r.verdict = 'ALLOW' AND (p->>'id')::bigint = j.path_id;

-- ---------------------------------------------------------------- grants ----
REVOKE ALL ON ALL TABLES IN SCHEMA filescan FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA filescan FROM PUBLIC;
GRANT USAGE ON SCHEMA filescan TO filescan_app, filescan_admin, filescan_consumer;

-- The scanner can read published config and mark its status, never edit it.
GRANT SELECT ON config_version, known_bad_hash TO filescan_app;
GRANT UPDATE (status, activated_at, error) ON config_version TO filescan_app;
GRANT SELECT, INSERT, UPDATE ON scan_job, scan_result, scan_path_status TO filescan_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON scan_path, known_bad_hash TO filescan_admin;
GRANT SELECT ON ALL TABLES IN SCHEMA filescan TO filescan_admin;
GRANT EXECUTE ON FUNCTION publish_config() TO filescan_admin;

GRANT SELECT ON clean_file TO filescan_consumer;
COMMIT;
