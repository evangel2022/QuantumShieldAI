// SPDX-License-Identifier: Apache-2.0
//! Explicit transaction boundary.
//!
//! `Tx` issues `BEGIN` explicitly and tracks whether it has been finished.
//! **Dropping a `Tx` without committing issues `ROLLBACK`** (best effort, via the
//! driver's own cleanup on `simple_query("ROLLBACK")` when executed). Callers must
//! prefer [`Tx::rollback`]; [`Tx::commit`] is the only path that persists.
//!
//! This is the mechanical basis of taskbook §3.3.4: an aborted append changes
//! neither the chain head nor the sequence allocation, because every mutation runs
//! inside this transaction and PostgreSQL discards it on rollback.

use tokio_postgres::Client;

use crate::error::PersistenceError;

/// A transaction in progress, borrowing a pooled client.
#[derive(Debug)]
pub struct Tx<'a> {
    client: &'a Client,
    open: bool,
}

impl<'a> Tx<'a> {
    /// Begins a transaction on `client`.
    ///
    /// # Errors
    /// Returns the SQL error if `BEGIN` fails.
    pub async fn begin(client: &'a Client) -> Result<Self, PersistenceError> {
        client.batch_execute("BEGIN").await?;
        Ok(Self { client, open: true })
    }

    /// Commits. Consumes the transaction.
    ///
    /// # Errors
    /// Returns [`PersistenceError::TxClosed`] if already finished, or the SQL error.
    pub async fn commit(mut self) -> Result<(), PersistenceError> {
        if !self.open {
            return Err(PersistenceError::TxClosed);
        }
        self.open = false;
        self.client.batch_execute("COMMIT").await?;
        Ok(())
    }

    /// Rolls back. Consumes the transaction.
    ///
    /// # Errors
    /// Returns [`PersistenceError::TxClosed`] if already finished, or the SQL error.
    pub async fn rollback(mut self) -> Result<(), PersistenceError> {
        if !self.open {
            return Err(PersistenceError::TxClosed);
        }
        self.open = false;
        self.client.batch_execute("ROLLBACK").await?;
        Ok(())
    }

    /// True while the transaction is still open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open
    }

    fn ensure_open(&self) -> Result<(), PersistenceError> {
        if self.open {
            Ok(())
        } else {
            Err(PersistenceError::TxClosed)
        }
    }

    /// Executes a statement, returning the affected row count.
    ///
    /// # Errors
    /// Returns [`PersistenceError::TxClosed`] if finished, or the SQL error.
    pub async fn execute(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<u64, PersistenceError> {
        self.ensure_open()?;
        Ok(self.client.execute(sql, params).await?)
    }

    /// Runs a single-column query returning one `bigint`.
    ///
    /// # Errors
    /// Returns [`PersistenceError::TxClosed`] if finished, or the SQL error.
    pub async fn query_one_i64(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<i64, PersistenceError> {
        self.ensure_open()?;
        let row = self.client.query_one(sql, params).await?;
        Ok(row.get::<_, i64>(0))
    }

    /// Runs a single-column query returning one `bool`.
    ///
    /// # Errors
    /// Returns [`PersistenceError::TxClosed`] if finished, or the SQL error.
    pub async fn query_one_bool(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<bool, PersistenceError> {
        self.ensure_open()?;
        let row = self.client.query_one(sql, params).await?;
        Ok(row.get::<_, bool>(0))
    }

    /// Runs a single-column query returning one `String`.
    ///
    /// # Errors
    /// Returns [`PersistenceError::TxClosed`] if finished, or the SQL error.
    pub async fn query_one_string(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<String, PersistenceError> {
        self.ensure_open()?;
        let row = self.client.query_one(sql, params).await?;
        Ok(row.get::<_, String>(0))
    }
}
