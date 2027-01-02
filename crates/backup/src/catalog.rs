//! What is in a dump: which tables, and whose each row is.

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

/// Describes a dump, and is written once everything else is.
#[derive(Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub tables: Vec<Table>,
    pub sequences: Vec<Sequence>,
    pub references: Vec<Reference>,
    /// How many objects the rows are in.
    pub parts: u32,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Table {
    /// Quoted, with its schema.
    pub name: String,
    /// Quoted. Without those that Postgres computes.
    pub columns: Vec<String>,
    pub rows: u64,
}

#[derive(Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct Sequence {
    pub name: String,
    /// `None` if it was never used.
    pub last_value: Option<i64>,
}

/// A foreign key.
#[derive(Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct Reference {
    pub child: String,
    pub child_columns: Vec<String>,
    pub parent: String,
    pub parent_columns: Vec<String>,
    /// Whether rows stay when what they refer to goes.
    pub nullable: bool,
}

/// Tables that stay empty after a restore, apart from the key store, which has a backup
/// of its own. Everybody signs in again. Mail and notifications that waited are late, or
/// have been sent since. The search index is made anew.
const LEFT_OUT: [&str; 7] = [
    "app.admin_access",
    "app.auth_tokens",
    "app.search_queue",
    "app.sessions",
    "app.throttle",
    "pgmq.q_email",
    "pgmq.q_push",
];

pub(crate) async fn tables(db: &mut PgConnection) -> Result<Vec<Table>, sqlx::Error> {
    let tables: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT format('%I.%I', n.nspname, c.relname),
                array_agg(quote_ident(a.attname) ORDER BY a.attnum)
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_attribute a ON a.attrelid = c.oid
         WHERE n.nspname IN ('app', 'pgmq', 'public') AND c.relkind = 'r'
           AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
           AND n.nspname || '.' || c.relname <> ALL ($1)
         GROUP BY 1 ORDER BY 1",
    )
    .bind(LEFT_OUT.as_slice())
    .fetch_all(db)
    .await?;
    let table = |(name, columns)| Table {
        name,
        columns,
        rows: 0,
    };
    Ok(tables.into_iter().map(table).collect())
}

pub(crate) async fn sequences(db: &mut PgConnection) -> Result<Vec<Sequence>, sqlx::Error> {
    sqlx::query_as(
        "SELECT format('%I.%I', schemaname, sequencename) AS name, last_value FROM pg_sequences
         WHERE schemaname IN ('app', 'pgmq', 'public') ORDER BY 1",
    )
    .fetch_all(db)
    .await
}

pub(crate) async fn references(db: &mut PgConnection) -> Result<Vec<Reference>, sqlx::Error> {
    sqlx::query_as(
        "SELECT format('%I.%I', cn.nspname, c.relname) AS child,
                (SELECT array_agg(quote_ident(a.attname) ORDER BY k.at)
                 FROM unnest(f.conkey) WITH ORDINALITY k (attnum, at)
                 JOIN pg_attribute a ON a.attrelid = f.conrelid AND a.attnum = k.attnum) AS child_columns,
                format('%I.%I', pn.nspname, p.relname) AS parent,
                (SELECT array_agg(quote_ident(a.attname) ORDER BY k.at)
                 FROM unnest(f.confkey) WITH ORDINALITY k (attnum, at)
                 JOIN pg_attribute a ON a.attrelid = f.confrelid AND a.attnum = k.attnum) AS parent_columns,
                f.confdeltype = 'n' AS nullable
         FROM pg_constraint f
         JOIN pg_class c ON c.oid = f.conrelid JOIN pg_namespace cn ON cn.oid = c.relnamespace
         JOIN pg_class p ON p.oid = f.confrelid JOIN pg_namespace pn ON pn.oid = p.relnamespace
         WHERE f.contype = 'f' ORDER BY f.conrelid::regclass::text, f.conname",
    )
    .fetch_all(db)
    .await
}

/// Nobody has a key with this id, so what it owns is left out.
const NOBODY: Uuid = Uuid::nil();

/// Common table expressions that say whose the contents of the pool are.
///
/// `hook` has the feeds that a tenant pushes to, and `private` the items that came from
/// nowhere else. Those are the tenant's own, unlike everything that was published.
/// Whatever is about to be deleted, because its tenant was or no feed has it any more, is
/// nobody's. Items that several tenants pushed are shared.
fn owners() -> String {
    format!(
        "hook AS MATERIALIZED (
             SELECT f.id AS feed_id, coalesce(w.tenant_id, '{NOBODY}') AS owner
             FROM app.feeds f LEFT JOIN app.webhooks w ON w.feed_id = f.id
             WHERE f.adapter = 'webhook' AND f.url <> 'sample:'
         ), named AS (
             SELECT item_id, feed_id FROM app.feed_items
             UNION SELECT item_id, feed_id FROM app.tenant_items
         ), private AS MATERIALIZED (
             SELECT i.id AS item_id,
                    CASE count(DISTINCT h.owner) FILTER (WHERE h.owner <> '{NOBODY}')
                        WHEN 0 THEN '{NOBODY}'
                        WHEN 1 THEN (array_agg(h.owner) FILTER (WHERE h.owner <> '{NOBODY}'))[1]
                    END AS owner
             FROM app.items i
             LEFT JOIN named n ON n.item_id = i.id
             LEFT JOIN hook h ON h.feed_id = n.feed_id
             GROUP BY i.id
             HAVING bool_and(n.feed_id IS NULL OR h.feed_id IS NOT NULL)
         )"
    )
}

/// Copies out a table, with each row's owner first. Rows of one owner are together.
pub(crate) fn rows(table: &Table) -> String {
    let columns: Vec<String> = table
        .columns
        .iter()
        .map(|name| format!("t.{name}"))
        .collect();
    let columns = columns.join(", ");
    let name = &table.name;
    let pool = |key, owners_table, owners_key| {
        let owners = owners();
        format!(
            "WITH {owners} SELECT coalesce(o.owner::text, ''), {columns} FROM {name} t
             LEFT JOIN {owners_table} o ON o.{owners_key} = t.{key} ORDER BY 1"
        )
    };
    let by = |owner: &str| {
        format!("SELECT coalesce(({owner})::text, ''), {columns} FROM {name} t ORDER BY 1")
    };
    let query = match name.as_str() {
        "app.feeds" => pool("id", "hook", "feed_id"),
        "app.feed_items" => pool("feed_id", "hook", "feed_id"),
        "app.items" => pool("id", "private", "item_id"),
        "app.classifications" => pool("item_id", "private", "item_id"),
        "app.tenants" => by("t.id"),
        _ if table.columns.iter().any(|column| column == "tenant_id") => {
            by(&format!("nullif(t.tenant_id, '{NOBODY}')"))
        }
        name if name.starts_with("pgmq.q_") => by("t.message ->> 'tenant'"),
        _ => format!("SELECT '', {columns} FROM {name} t"),
    };
    format!("COPY ({query}) TO STDOUT")
}

/// The names of all originals, and whose they are.
pub(crate) fn originals() -> String {
    let owners = owners();
    format!(
        "WITH {owners}
         SELECT i.body_raw_key, p.owner FROM app.items i LEFT JOIN private p ON p.item_id = i.id
         WHERE i.body_raw_key IS NOT NULL
         UNION
         SELECT e.warc_key, h.owner FROM app.feed_items e LEFT JOIN hook h ON h.feed_id = e.feed_id
         WHERE e.warc_key IS NOT NULL"
    )
}
