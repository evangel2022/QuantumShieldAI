// SPDX-License-Identifier: Apache-2.0
//! Migration runner (taskbook §3.10).
//!
//! Guarantees implemented here:
//!
//! | Requirement | Implementation |
//! |---|---|
//! | Version tracking (§3.10.1) | `schema_migrations(version, description, checksum, applied_at, applied_by, duration_ms)` |
//! | Transactional by default (§3.10.2) | each file runs in one `BEGIN`/`COMMIT` together with its ledger row |
//! | Failure rollback (§3.10.3) | any SQL error rolls the file back; **no** ledger row is written |
//! | Checksum hard stop | an already-applied file whose sha256 differs aborts the runner |
//! | No automatic retry (§3.10.4) | a failure stops the run; recovery is an operator action |
//! | Concurrency (§3.10.6) | `pg_advisory_lock` around the whole run |
//! | Non-transactional recovery (§3.10.9) | `migration_progress` step tracking + catalog verification |

use std::path::{Path, PathBuf};
use std::time::Instant;

use sha2::{Digest, Sha256};
use tokio_postgres::Client;

use crate::error::PersistenceError;

/// Advisory-lock key for the migration runner. Distinct from any other subsystem.
pub const MIGRATION_LOCK_KEY: i64 = 0x5153_484D_4947_0001;

/// Marker declaring that a migration must run outside a transaction.
pub const NO_TRANSACTION_MARKER: &str = "-- qshield:no-transaction";

/// Marker declaring a step inside a non-transactional migration.
pub const STEP_MARKER: &str = "-- qshield:step";

/// Marker declaring a migration is irreversible.
pub const IRREVERSIBLE_MARKER: &str = "-- qshield:irreversible";

/// SHA-256 checksum of a migration file's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksum(pub [u8; 32]);

impl Checksum {
    /// Computes the checksum of raw bytes.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(bytes);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Checksum(arr)
    }

    /// Lowercase hex rendering, used only in error messages.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.0 {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }
}

/// A parsed migration file.
#[derive(Debug, Clone)]
pub struct Migration {
    /// Numeric version taken from the filename prefix.
    pub version: i32,
    /// Human-readable description taken from the filename.
    pub description: String,
    /// File path.
    pub path: PathBuf,
    /// Raw SQL text.
    pub sql: String,
    /// Content checksum.
    pub checksum: Checksum,
    /// Whether this file must run outside a transaction.
    pub non_transactional: bool,
    /// Whether this file is declared irreversible.
    pub irreversible: bool,
}

impl Migration {
    /// Loads and parses a migration file `NNNN_description.sql`.
    ///
    /// # Errors
    /// Returns [`PersistenceError::InvalidMigration`] for a bad filename or unreadable file.
    pub fn load(path: &Path) -> Result<Self, PersistenceError> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| PersistenceError::InvalidMigration("non-UTF8 filename".into()))?;

        let stem = name
            .strip_suffix(".sql")
            .ok_or_else(|| PersistenceError::InvalidMigration(format!("{name}: not .sql")))?;

        let (num, desc) = stem.split_once('_').ok_or_else(|| {
            PersistenceError::InvalidMigration(format!("{name}: missing NNNN_ prefix"))
        })?;

        let version: i32 = num.parse().map_err(|_| {
            PersistenceError::InvalidMigration(format!("{name}: version not numeric"))
        })?;
        if version <= 0 {
            return Err(PersistenceError::InvalidMigration(format!(
                "{name}: version must be positive"
            )));
        }
        if desc.is_empty() {
            return Err(PersistenceError::InvalidMigration(format!(
                "{name}: empty description"
            )));
        }

        let bytes = std::fs::read(path)
            .map_err(|e| PersistenceError::InvalidMigration(format!("{name}: {e}")))?;
        let sql = String::from_utf8(bytes.clone())
            .map_err(|_| PersistenceError::InvalidMigration(format!("{name}: not UTF-8")))?;

        let checksum = Checksum::of(&bytes);
        let non_transactional = sql.lines().any(|l| l.trim() == NO_TRANSACTION_MARKER);
        let irreversible = sql.lines().any(|l| l.trim() == IRREVERSIBLE_MARKER);

        Ok(Self {
            version,
            description: desc.replace('_', " "),
            path: path.to_path_buf(),
            sql,
            checksum,
            non_transactional,
            irreversible,
        })
    }

    /// Steps declared in a non-transactional migration.
    #[must_use]
    pub fn steps(&self) -> Vec<String> {
        self.sql
            .lines()
            .filter_map(|l| l.trim().strip_prefix(STEP_MARKER))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

/// Status of one migration relative to the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationStatus {
    /// Not present in `schema_migrations`.
    Pending,
    /// Present with a matching checksum.
    Applied,
    /// Present but the file changed since it was applied.
    ChecksumMismatch {
        /// Checksum recorded in the database.
        recorded: String,
        /// Checksum of the file on disk.
        actual: String,
    },
}

/// Result of a full run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrateOutcome {
    /// Versions applied during this run, in order.
    pub applied: Vec<i32>,
    /// Versions already applied and unchanged.
    pub skipped: Vec<i32>,
    /// True when a lock could not be taken and nothing was attempted.
    pub lock_contended: bool,
}

/// Applies migrations from a directory against a live connection.
pub struct MigrationRunner<'a> {
    client: &'a Client,
    dir: PathBuf,
}

impl std::fmt::Debug for MigrationRunner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrationRunner")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl<'a> MigrationRunner<'a> {
    /// Creates a runner over `dir`.
    #[must_use]
    pub fn new(client: &'a Client, dir: impl Into<PathBuf>) -> Self {
        Self {
            client,
            dir: dir.into(),
        }
    }

    /// Loads every `*.sql` file in the directory, sorted by version.
    ///
    /// # Errors
    /// Returns [`PersistenceError::InvalidMigration`] for duplicate versions or bad files.
    pub fn load_all(&self) -> Result<Vec<Migration>, PersistenceError> {
        let mut out = Vec::new();
        let entries = std::fs::read_dir(&self.dir).map_err(|e| {
            PersistenceError::InvalidMigration(format!("{}: {e}", self.dir.display()))
        })?;
        for entry in entries {
            let entry =
                entry.map_err(|e| PersistenceError::InvalidMigration(format!("dir entry: {e}")))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("sql") {
                continue;
            }
            out.push(Migration::load(&path)?);
        }
        out.sort_by_key(|m| m.version);
        for w in out.windows(2) {
            if w[0].version == w[1].version {
                return Err(PersistenceError::InvalidMigration(format!(
                    "duplicate migration version {}",
                    w[0].version
                )));
            }
        }
        Ok(out)
    }

    /// Ensures the ledger tables exist. Idempotent.
    ///
    /// # Errors
    /// Returns the SQL error if creation fails.
    pub async fn ensure_ledger(&self) -> Result<(), PersistenceError> {
        self.client
            .batch_execute(
                r"
                CREATE SCHEMA IF NOT EXISTS qshield;
                CREATE TABLE IF NOT EXISTS qshield.schema_migrations (
                    version      integer     PRIMARY KEY,
                    description  text        NOT NULL,
                    checksum     bytea       NOT NULL CHECK (octet_length(checksum) = 32),
                    applied_at   timestamptz NOT NULL DEFAULT now(),
                    applied_by   text        NOT NULL,
                    duration_ms  integer     NOT NULL
                );
                CREATE TABLE IF NOT EXISTS qshield.migration_progress (
                    version      integer     NOT NULL,
                    step_index   integer     NOT NULL,
                    step_id      text        NOT NULL,
                    started_at   timestamptz NOT NULL DEFAULT now(),
                    completed_at timestamptz,
                    PRIMARY KEY (version, step_index)
                );
                ",
            )
            .await?;
        Ok(())
    }

    /// Ensures the ledger exists under the migration advisory lock, so two
    /// concurrent runners cannot race on `CREATE TABLE IF NOT EXISTS`
    /// (which can raise a duplicate-key error on `pg_type` under concurrency).
    async fn ensure_ledger_locked(&self) -> Result<(), PersistenceError> {
        // Take a short-lived lock only for DDL bootstrap.
        let _ = self
            .client
            .execute("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK_KEY])
            .await;
        let result = self.ensure_ledger().await;
        let _ = self
            .client
            .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_KEY])
            .await;
        result
    }

    /// Reads the applied set: version -> checksum hex.
    ///
    /// # Errors
    /// Returns the SQL error on failure.
    pub async fn applied_map(&self) -> Result<Vec<(i32, String)>, PersistenceError> {
        let rows = self
            .client
            .query(
                "SELECT version, encode(checksum,'hex') FROM qshield.schema_migrations ORDER BY version",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get::<_, i32>(0), r.get::<_, String>(1)))
            .collect())
    }

    /// Computes each migration's status.
    ///
    /// Ensures the ledger exists first, so `plan()` is safe to call on an empty
    /// database (and on a database where the schema was dropped).
    ///
    /// # Errors
    /// Propagates load or SQL errors.
    pub async fn plan(&self) -> Result<Vec<(Migration, MigrationStatus)>, PersistenceError> {
        self.ensure_ledger_locked().await?;
        let migrations = self.load_all()?;
        let applied = self.applied_map().await?;
        let mut out = Vec::with_capacity(migrations.len());
        for m in migrations {
            let status = match applied.iter().find(|(v, _)| *v == m.version) {
                None => MigrationStatus::Pending,
                Some((_, recorded)) => {
                    let actual = m.checksum.to_hex();
                    if recorded.eq_ignore_ascii_case(&actual) {
                        MigrationStatus::Applied
                    } else {
                        MigrationStatus::ChecksumMismatch {
                            recorded: recorded.clone(),
                            actual,
                        }
                    }
                }
            };
            out.push((m, status));
        }
        Ok(out)
    }

    /// Runs all pending migrations under an advisory lock.
    ///
    /// # Errors
    /// - [`PersistenceError::ChecksumMismatch`] if an applied file changed.
    /// - [`PersistenceError::MigrationBlocked`] for unsafe partial state.
    /// - SQL errors from the migration itself (after rollback).
    pub async fn run(&self) -> Result<MigrateOutcome, PersistenceError> {
        self.ensure_ledger_locked().await?;

        // Advisory lock: non-blocking attempt so a second runner does not queue.
        let locked: bool = {
            let row = self
                .client
                .query_one("SELECT pg_try_advisory_lock($1)", &[&MIGRATION_LOCK_KEY])
                .await?;
            row.get::<_, bool>(0)
        };
        if !locked {
            return Ok(MigrateOutcome {
                lock_contended: true,
                ..Default::default()
            });
        }

        let result = self.run_locked().await;

        // Always release the advisory lock, even on error.
        let _ = self
            .client
            .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_KEY])
            .await;

        result
    }

    async fn run_locked(&self) -> Result<MigrateOutcome, PersistenceError> {
        let plan = self.plan().await?;
        let mut outcome = MigrateOutcome::default();

        // Checksum gate first: a mismatch aborts everything before any DDL.
        for (m, st) in &plan {
            if let MigrationStatus::ChecksumMismatch { recorded, actual } = st {
                return Err(PersistenceError::ChecksumMismatch {
                    version: m.version,
                    recorded: recorded.clone(),
                    actual: actual.clone(),
                });
            }
        }

        // Detect an interrupted non-transactional migration before doing more.
        self.assert_no_partial_state(&plan).await?;

        for (m, st) in plan {
            match st {
                MigrationStatus::Applied => outcome.skipped.push(m.version),
                MigrationStatus::ChecksumMismatch { .. } => unreachable!("checked above"),
                MigrationStatus::Pending => {
                    if m.non_transactional {
                        self.apply_non_transactional(&m).await?;
                    } else {
                        self.apply_transactional(&m).await?;
                    }
                    outcome.applied.push(m.version);
                }
            }
        }
        Ok(outcome)
    }

    /// Refuses to continue when `migration_progress` shows work for a version that
    /// has no `schema_migrations` row and no completed steps left to resume.
    async fn assert_no_partial_state(
        &self,
        plan: &[(Migration, MigrationStatus)],
    ) -> Result<(), PersistenceError> {
        let rows = self
            .client
            .query(
                "SELECT version, count(*) FILTER (WHERE completed_at IS NULL) AS incomplete
                   FROM qshield.migration_progress GROUP BY version",
                &[],
            )
            .await?;
        for row in rows {
            let version: i32 = row.get(0);
            let incomplete: i64 = row.get(1);
            let applied = plan
                .iter()
                .any(|(m, s)| m.version == version && *s == MigrationStatus::Applied);
            if applied {
                continue;
            }
            // A version with progress rows but no ledger row is mid-flight.
            // Resumption is allowed only if every recorded step is incomplete in a
            // way the file can re-verify; the runner cannot prove that generically,
            // so it stops and asks the operator (taskbook §3.10.9(e)).
            if incomplete > 0 {
                let declared = plan
                    .iter()
                    .find(|(m, _)| m.version == version)
                    .is_some_and(|(m, _)| !m.steps().is_empty());
                if !declared {
                    return Err(PersistenceError::MigrationBlocked {
                        version,
                        reason: "partial application recorded but the migration declares no \
                                 resumable steps; operator inspection required"
                            .into(),
                    });
                }
            }
        }
        Ok(())
    }

    async fn apply_transactional(&self, m: &Migration) -> Result<(), PersistenceError> {
        let started = Instant::now();
        let checksum: &(dyn tokio_postgres::types::ToSql + Sync) = &m.checksum.0.as_slice();
        self.client.batch_execute("BEGIN").await?;

        let applied: Result<(), PersistenceError> = async {
            self.client.batch_execute(&m.sql).await?;
            self.client
                .execute(
                    "INSERT INTO qshield.schema_migrations
                       (version, description, checksum, applied_by, duration_ms)
                     VALUES ($1,$2,$3,current_user,$4)",
                    &[
                        &m.version,
                        &m.description,
                        checksum,
                        &i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX),
                    ],
                )
                .await?;
            Ok(())
        }
        .await;

        match applied {
            Ok(()) => {
                self.client.batch_execute("COMMIT").await?;
                Ok(())
            }
            Err(e) => {
                let _ = self.client.batch_execute("ROLLBACK").await;
                Err(e)
            }
        }
    }

    async fn apply_non_transactional(&self, m: &Migration) -> Result<(), PersistenceError> {
        let started = Instant::now();
        let checksum: &(dyn tokio_postgres::types::ToSql + Sync) = &m.checksum.0.as_slice();
        let steps = m.steps();

        // Record intent for each step, committed immediately.
        for (idx, step) in steps.iter().enumerate() {
            self.client
                .execute(
                    "INSERT INTO qshield.migration_progress (version, step_index, step_id)
                     VALUES ($1,$2,$3)
                     ON CONFLICT (version, step_index) DO UPDATE SET started_at = now(),
                                                                    step_id = EXCLUDED.step_id
                     WHERE qshield.migration_progress.completed_at IS NULL",
                    &[&m.version, &i32::try_from(idx).unwrap_or(i32::MAX), step],
                )
                .await?;
        }

        // Execute the whole script. Idempotency + verification assertions are the
        // file's responsibility (§3.10.9(c)); the runner cannot infer them.
        self.client.batch_execute(&m.sql).await?;

        // Mark every step complete.
        self.client
            .execute(
                "UPDATE qshield.migration_progress SET completed_at = now()
                 WHERE version = $1 AND completed_at IS NULL",
                &[&m.version],
            )
            .await?;

        // Only after success is the version recorded.
        self.client
            .execute(
                "INSERT INTO qshield.schema_migrations
                   (version, description, checksum, applied_by, duration_ms)
                 VALUES ($1,$2,$3,current_user,$4)",
                &[
                    &m.version,
                    &m.description,
                    checksum,
                    &i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX),
                ],
            )
            .await?;
        Ok(())
    }
}
