//! Tenant-scoped transactions: the only way to reach tenant data.

use std::ops::{Deref, DerefMut};

use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::audit;

/// A transaction in which row level security shows exactly one tenant.
/// Dropping it without [`commit`](Self::commit) rolls back.
pub struct TenantTx {
    tenant: Uuid,
    inner: Transaction<'static, Postgres>,
    pub(crate) entries: Vec<audit::Entry>,
}

impl TenantTx {
    /// # Errors
    /// If the database is unavailable.
    pub async fn begin(pool: &PgPool, tenant: Uuid) -> Result<Self, sqlx::Error> {
        let mut tx = Self {
            tenant,
            inner: pool.begin().await?,
            entries: Vec::new(),
        };
        tx.look_at(tenant).await?;
        Ok(tx)
    }

    /// `true` limits the setting to this transaction. Connections are shared
    /// through pgBouncer, so a session-wide setting would leak to others.
    pub(crate) async fn look_at(&mut self, tenant: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant.to_string())
            .execute(&mut *self.inner)
            .await?;
        Ok(())
    }

    #[must_use]
    pub fn tenant(&self) -> Uuid {
        self.tenant
    }

    /// # Errors
    /// If the commit fails, in which case nothing was changed.
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        self.inner.commit().await?;
        for entry in self.entries {
            entry.log();
        }
        Ok(())
    }
}

impl Deref for TenantTx {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.inner
    }
}

impl DerefMut for TenantTx {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.inner
    }
}
