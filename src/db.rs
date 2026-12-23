use crate::checks::{Reason, Report};
use crate::config::Settings;
use crate::storage::Ident;
use anyhow::{bail, Context, Result};
use postgres::{Client, NoTls};
use std::time::Duration;
use uuid::Uuid;

/// A connection that is opened when needed and reopened after an error.
pub struct Db {
    cfg: postgres::Config,
    ca: Option<std::path::PathBuf>,
    client: Option<Client>,
}

pub struct Job {
    pub id: Uuid,
    pub name: Vec<u8>,
    pub ident: Ident,
    pub publishing: bool,
    pub attempts: i32,
    pub stored_name: Option<String>,
    pub sha256: Option<String>,
    pub verdict: Option<String>,
    pub token: Uuid,
}

pub struct Outcome<'a> {
    pub report: &'a Report,
    pub sha256: Option<&'a str>,
    pub stored_name: &'a str,
    pub rules_version: &'a str,
    pub clamav_version: Option<&'a str>,
    pub duration_ms: i64,
}

#[derive(Debug)]
pub struct LostLease;
impl std::fmt::Display for LostLease {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("another scanner instance took over this job")
    }
}
impl std::error::Error for LostLease {}

fn one(n: u64) -> Result<()> {
    if n == 1 {
        Ok(())
    } else {
        Err(LostLease.into())
    }
}

impl Db {
    pub fn new(s: &Settings) -> Result<Self> {
        let mut cfg: postgres::Config = s.database_url.parse().context("DATABASE_URL")?;
        cfg.application_name("filescan").connect_timeout(Duration::from_secs(10)).tcp_user_timeout(Duration::from_secs(30));
        Ok(Db { cfg, ca: s.db_ca_file.clone(), client: None })
    }

    fn connect(&self) -> Result<Client> {
        use postgres::config::SslMode;
        let mut c = if self.cfg.get_ssl_mode() == SslMode::Disable {
            self.cfg.connect(NoTls)?
        } else {
            let mut b = native_tls::TlsConnector::builder();
            if let Some(f) = &self.ca {
                b.add_root_certificate(native_tls::Certificate::from_pem(&std::fs::read(f)?)?);
            }
            self.cfg.connect(postgres_native_tls::MakeTlsConnector::new(b.build()?))?
        };
        c.batch_execute("SET statement_timeout = '30s'; SET search_path = filescan, pg_temp")?;
        Ok(c)
    }

    pub fn with<T>(&mut self, f: impl FnOnce(&mut Client) -> Result<T>) -> Result<T> {
        if self.client.as_ref().is_none_or(|c| c.is_closed()) {
            self.client = Some(self.connect().context("database")?);
        }
        let r = f(self.client.as_mut().unwrap());
        if r.as_ref().is_err_and(|e| e.downcast_ref::<LostLease>().is_none()) {
            self.client = None;
        }
        r.context("database")
    }

    /// Newest version that is not marked invalid.
    pub fn latest_config(&mut self) -> Result<Option<(i64, String, serde_json::Value)>> {
        self.with(|c| {
            Ok(c.query_opt("SELECT version, status, snapshot FROM config_version WHERE status <> 'invalid' ORDER BY version DESC LIMIT 1", &[])?
                .map(|r| (r.get(0), r.get(1), r.get(2))))
        })
    }

    pub fn latest_version(&mut self) -> Result<i64> {
        self.with(|c| Ok(c.query_one("SELECT coalesce(max(version), 0) FROM config_version WHERE status <> 'invalid'", &[])?.get(0)))
    }

    pub fn config_invalid(&mut self, v: i64, error: &str) -> Result<()> {
        // Only a version that never ran can be invalid.
        self.with(|c| {
            c.execute("UPDATE config_version SET status = 'invalid', error = $2 WHERE version = $1 AND status = 'pending'", &[&v, &error])?;
            Ok(())
        })
    }

    pub fn config_active(&mut self, v: i64) -> Result<()> {
        self.with(|c| {
            let mut t = c.transaction()?;
            t.execute("UPDATE config_version SET status = 'superseded' WHERE version < $1 AND status IN ('active','pending')", &[&v])?;
            t.execute("UPDATE config_version SET status = 'active', activated_at = now() WHERE version = $1 AND status = 'pending'", &[&v])?;
            t.commit()?;
            Ok(())
        })
    }

    pub fn path_status(&mut self, path: i64, instance: &str, error: Option<&str>) -> Result<()> {
        let state = if error.is_some() { "unavailable" } else { "ok" };
        self.with(|c| {
            c.execute(
                "INSERT INTO scan_path_status (path_id, instance, state, message) VALUES ($1,$2,$3,$4)
                 ON CONFLICT (path_id, instance) DO UPDATE SET state = $3, message = $4, updated_at = now()",
                &[&path, &instance, &state, &error],
            )?;
            Ok(())
        })
    }

    pub fn enqueue(&mut self, path: i64, version: i64, files: &[(Vec<u8>, Ident)]) -> Result<u64> {
        let mut n = 0;
        for part in files.chunks(500) {
            let ids: Vec<Uuid> = part.iter().map(|_| Uuid::new_v4()).collect();
            let show: Vec<String> = part.iter().map(|f| String::from_utf8_lossy(&f.0).into_owned()).collect();
            let raw: Vec<&[u8]> = part.iter().map(|f| f.0.as_slice()).collect();
            let size: Vec<i64> = part.iter().map(|f| f.1.size).collect();
            let time: Vec<i64> = part.iter().map(|f| f.1.mtime_ns).collect();
            n += self.with(|c| {
                Ok(c.execute(
                    "INSERT INTO scan_job (id, path_id, config_version, source_name, source_name_raw, source_size, source_mtime_ns)
                     SELECT i, $1, $2, s, r, z, m FROM unnest($3::uuid[], $4::text[], $5::bytea[], $6::bigint[], $7::bigint[]) AS u(i, s, r, z, m)
                     ON CONFLICT DO NOTHING",
                    &[&path, &version, &ids, &show, &raw, &size, &time],
                )?)
            })?;
        }
        Ok(n)
    }

    pub fn claim(&mut self, path: i64, version: i64, lease: f64) -> Result<Option<Job>> {
        let token = Uuid::new_v4();
        self.with(|c| {
            let r = c.query_opt(
                "UPDATE scan_job j SET lock_token = $2, locked_until = now() + make_interval(secs => $3), config_version = $4,
                        status = CASE j.status WHEN 'publishing' THEN 'publishing' ELSE 'scanning' END
                 WHERE id = (SELECT id FROM scan_job
                             WHERE path_id = $1 AND next_attempt_at <= now()
                               AND (status = 'queued' OR (status IN ('scanning','publishing') AND coalesce(locked_until, '-infinity') < now()))
                             ORDER BY next_attempt_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
                 RETURNING id, source_name_raw, source_size, source_mtime_ns, status, attempts, stored_name, sha256,
                           (SELECT verdict FROM scan_result r WHERE r.job_id = j.id)",
                &[&path, &token, &lease, &version],
            )?;
            Ok(r.map(|r| Job {
                id: r.get(0),
                name: r.get(1),
                ident: Ident { size: r.get(2), mtime_ns: r.get(3) },
                publishing: r.get::<_, String>(4) == "publishing",
                attempts: r.get(5),
                stored_name: r.get(6),
                sha256: r.get(7),
                verdict: r.get(8),
                token,
            }))
        })
    }

    pub fn renew(&mut self, j: &Job, lease: f64) -> Result<()> {
        self.with(|c| {
            one(c.execute("UPDATE scan_job SET locked_until = now() + make_interval(secs => $3) WHERE id = $1 AND lock_token = $2", &[&j.id, &j.token, &lease])?)
        })
    }

    /// Counted before the worker starts, so a crash of the whole scanner counts too.
    pub fn count_attempt(&mut self, j: &Job, delta: i32) -> Result<()> {
        self.with(|c| one(c.execute("UPDATE scan_job SET attempts = greatest(attempts + $3, 0) WHERE id = $1 AND lock_token = $2", &[&j.id, &j.token, &delta])?))
    }

    pub fn known_bad(&mut self, sha: &str) -> Result<Option<String>> {
        self.with(|c| Ok(c.query_opt("SELECT coalesce(note, '') FROM known_bad_hash WHERE sha256 = $1", &[&sha])?.map(|r| r.get(0))))
    }

    /// The result is stored before the file moves: nothing reaches clean/ without one.
    pub fn save_result(&mut self, j: &Job, o: &Outcome) -> Result<()> {
        let reasons: &Vec<Reason> = &o.report.reasons;
        let json = serde_json::to_value(reasons)?;
        let verdict = o.report.verdict().as_str();
        self.with(|c| {
            let mut t = c.transaction()?;
            one(t.execute(
                "UPDATE scan_job SET status = 'publishing', sha256 = $3, stored_name = $4 WHERE id = $1 AND lock_token = $2",
                &[&j.id, &j.token, &o.sha256, &o.stored_name],
            )?)?;
            t.execute(
                "INSERT INTO scan_result (job_id, verdict, reasons, detected_type, engine_version, rules_version, clamav_version, duration_ms)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                 ON CONFLICT (job_id) DO UPDATE SET verdict = $2, reasons = $3, detected_type = $4, engine_version = $5,
                   rules_version = $6, clamav_version = $7, duration_ms = $8, scanned_at = now()",
                &[&j.id, &verdict, &json, &o.report.detected_type, &env!("CARGO_PKG_VERSION"), &o.rules_version, &o.clamav_version, &o.duration_ms],
            )?;
            t.commit()?;
            Ok(())
        })
    }

    pub fn finish(&mut self, j: &Job, status: &str, sha: Option<&str>, note: Option<&str>) -> Result<()> {
        if !matches!(status, "done" | "cancelled") {
            bail!("bad final status");
        }
        self.with(|c| {
            one(c.execute(
                "UPDATE scan_job SET status = $3, sha256 = coalesce($4, sha256), last_error = $5, finished_at = now(), locked_until = NULL, lock_token = NULL
                 WHERE id = $1 AND lock_token = $2",
                &[&j.id, &j.token, &status, &sha, &note],
            )?)
        })
    }

    pub fn release(&mut self, j: &Job, delay_secs: f64, error: &str) -> Result<()> {
        self.with(|c| {
            one(c.execute(
                "UPDATE scan_job SET status = CASE status WHEN 'scanning' THEN 'queued' ELSE status END, locked_until = NULL, lock_token = NULL,
                        next_attempt_at = now() + make_interval(secs => $3), last_error = left($4, 1000)
                 WHERE id = $1 AND lock_token = $2",
                &[&j.id, &j.token, &delay_secs, &error],
            )?)
        })
    }
}
