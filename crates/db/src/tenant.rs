//! Tenant-scoped transactions: the only way to reach tenant data.

use std::ops::{Deref, DerefMut};

use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

/// A transaction in which row level security shows exactly one tenant.
/// Dropping it without [`commit`](Self::commit) rolls back.
pub struct TenantTx {
    tenant: Uuid,
    inner: Transaction<'static, Postgres>,
}

impl TenantTx {
    /// # Errors
    /// If the database is unavailable.
    pub async fn begin(pool: &PgPool, tenant: Uuid) -> Result<Self, sqlx::Error> {
        let mut inner = pool.begin().await?;
        // `true` limits the setting to this transaction. Connections are shared
        // through pgBouncer, so a session-wide setting would leak to others.
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant.to_string())
            .execute(&mut *inner)
            .await?;
        Ok(Self { tenant, inner })
    }

    #[must_use]
    pub fn tenant(&self) -> Uuid {
        self.tenant
    }

    /// # Errors
    /// If the commit fails, in which case nothing was changed.
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        self.inner.commit().await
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
