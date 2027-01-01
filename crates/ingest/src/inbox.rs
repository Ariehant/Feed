//! What a tenant received, and what they did with it. Runs in the web process,
//! and in the worker to tell them about it.

use feed_db::TenantTx;
use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, FromRow};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const PAGE: i64 = 50;
/// Counting stops here: nobody cares whether it is 1000 or 100,000.
const MOST_COUNTED: i64 = 1000;

#[derive(Debug, thiserror::Error)]
pub enum InboxError {
    #[error("a priority is a number from 1 to 4")]
    Priority,
    #[error("no such item")]
    NotFound,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum View {
    /// Everything, copies included.
    #[default]
    All,
    /// What is left to look at. A copy shows up as part of the first one.
    Inbox,
    /// What was archived, and P4.
    Archive,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct Filter {
    #[serde(default)]
    pub view: View,
    pub priority: Option<i16>,
    #[serde(default)]
    pub unread: bool,
    /// Continue after this item, the last of the page before.
    pub before: Option<Uuid>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum Status {
    Unread,
    Read,
    Archived,
}

/// An item in a list. All text is plain and by strangers: it may contain `<`.
#[derive(Debug, FromRow, Serialize)]
pub struct Item {
    pub id: Uuid,
    pub feed_id: Uuid,
    /// The feed's title. `None` if it has none, or is no longer subscribed to.
    pub feed: Option<String>,
    pub url: Option<String>,
    pub title: String,
    /// How the text begins.
    pub excerpt: String,
    pub duplicate_of: Option<Uuid>,
    /// `waiting`, `classified`, `unclassified`, `failed` or `allowlisted`.
    pub state: String,
    pub status: Status,
    /// 1 to 4. `None` until the item is scored.
    pub priority: Option<i16>,
    /// What the policy says, if somebody decided otherwise.
    pub suggested_priority: Option<i16>,
    pub score: Option<i16>,
    pub tier: Option<String>,
    /// By the model.
    pub summary: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub published_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub delivered_at: OffsetDateTime,
}

/// An item with everything there is to know about it.
#[derive(Debug, Serialize)]
pub struct Detail {
    #[serde(flatten)]
    pub item: Item,
    pub body: String,
    /// A list of `{"kind": …, "value": …}`.
    pub entities: Option<serde_json::Value>,
    /// The same from other feeds.
    pub copies: Vec<Duplicate>,
}

#[derive(Debug, FromRow, Serialize)]
pub struct Duplicate {
    pub id: Uuid,
    pub url: Option<String>,
    pub title: String,
    pub feed: Option<String>,
}

/// What to change about an item. A missing field stays as it is.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct Triage {
    pub status: Option<Status>,
    #[serde(default)]
    pub priority: Decision,
}

/// Who decides about the priority of an item.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(from = "Option<i16>")]
pub enum Decision {
    /// Whoever did so far. For a missing field.
    #[default]
    Unchanged,
    /// The policy again. Written `null`.
    Policy,
    User(i16),
}

impl From<Option<i16>> for Decision {
    fn from(value: Option<i16>) -> Self {
        value.map_or(Self::Policy, Self::User)
    }
}

/// Unread items in the inbox. Each number stops at 1000.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Unread {
    pub p1: i64,
    pub p2: i64,
    pub p3: i64,
    /// Not scored yet.
    pub waiting: i64,
}

/// P2 of the last day and P3 of the last week, unless archived.
#[derive(Debug, Serialize)]
pub struct Digest {
    pub daily: Section,
    pub weekly: Section,
}

#[derive(Debug, Serialize)]
pub struct Section {
    /// Up to 1000.
    pub total: i64,
    /// The 50 with the highest score.
    pub items: Vec<Item>,
}

/// Joins what belongs to an item. Conditions and order follow.
const ITEMS: &str = "
    SELECT i.id, t.feed_id, f.title AS feed, i.url, i.title, left(i.body_clean, 300) AS excerpt,
           t.duplicate_of, t.state, t.status, t.shown_priority AS priority,
           CASE WHEN t.user_priority <> t.priority THEN t.priority END AS suggested_priority,
           t.score, i.published_at, t.delivered_at,
           CASE WHEN t.own_model THEN o.tier ELSE c.tier END AS tier,
           CASE WHEN t.own_model THEN o.summary ELSE c.summary END AS summary
    FROM app.tenant_items t JOIN app.items i ON i.id = t.item_id
    LEFT JOIN app.feeds f ON f.id = t.feed_id
    LEFT JOIN app.classifications c ON c.item_id = t.item_id
    LEFT JOIN app.tenant_classifications o ON o.item_id = t.item_id AND o.tenant_id = t.tenant_id";

/// Copies are hidden, except from a source that the tenant always wants to see.
const NOT_A_COPY: &str = "(t.duplicate_of IS NULL OR t.state = 'allowlisted')";

/// Items of one delivery have the same time, so it takes all three.
const NEWEST_FIRST: &str =
    "ORDER BY t.delivered_at DESC, coalesce(i.published_at, '-infinity') DESC, i.id DESC";

/// One page, newest first.
///
/// # Errors
/// If the database is unavailable.
pub async fn list(tx: &mut TenantTx, filter: Filter) -> Result<Vec<Item>, InboxError> {
    let view = match filter.view {
        View::All => "true".to_owned(),
        View::Inbox => format!("NOT t.filed AND {NOT_A_COPY}"),
        View::Archive => "t.filed".to_owned(),
    };
    let sql = format!(
        "{ITEMS}
         WHERE {view}
           AND ($2::smallint IS NULL OR t.shown_priority = $2)
           AND (NOT $3 OR t.status = 'unread')
           AND ($4::uuid IS NULL OR
                (t.delivered_at, coalesce(i.published_at, '-infinity'), i.id) < (
                    SELECT last.delivered_at, coalesce(l.published_at, '-infinity'), l.id
                    FROM app.tenant_items last JOIN app.items l ON l.id = last.item_id
                    WHERE last.item_id = $4))
         {NEWEST_FIRST} LIMIT $1"
    );
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(PAGE)
        .bind(filter.priority)
        .bind(filter.unread)
        .bind(filter.before)
        .fetch_all(&mut **tx)
        .await?)
}

/// The items among `ids` that the tenant has, in the order of `ids`.
///
/// # Errors
/// If the database is unavailable.
pub async fn select(tx: &mut TenantTx, ids: &[Uuid]) -> Result<Vec<Item>, InboxError> {
    let sql = format!("{ITEMS} WHERE t.item_id = ANY ($1) ORDER BY array_position($1, t.item_id)");
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(ids)
        .fetch_all(&mut **tx)
        .await?)
}

/// # Errors
/// If the tenant has no such item.
pub async fn detail(tx: &mut TenantTx, id: Uuid) -> Result<Detail, InboxError> {
    let item = select(tx, &[id]).await?.pop().ok_or(InboxError::NotFound)?;
    let (body, entities) = sqlx::query_as(
        "SELECT i.body_clean, CASE WHEN t.own_model THEN o.entities ELSE c.entities END
         FROM app.tenant_items t JOIN app.items i ON i.id = t.item_id
         LEFT JOIN app.classifications c ON c.item_id = t.item_id
         LEFT JOIN app.tenant_classifications o ON o.item_id = t.item_id AND o.tenant_id = t.tenant_id
         WHERE t.item_id = $1",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    let copies = sqlx::query_as(
        "SELECT i.id, i.url, i.title, f.title AS feed
         FROM app.tenant_items t JOIN app.items i ON i.id = t.item_id
         LEFT JOIN app.feeds f ON f.id = t.feed_id
         WHERE t.duplicate_of = $1 ORDER BY t.delivered_at, i.id LIMIT 20",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(Detail {
        item,
        body,
        entities,
        copies,
    })
}

/// Changes an item and returns it as it is then.
///
/// # Errors
/// If the tenant has no such item, or the priority is out of range.
pub async fn triage(tx: &mut TenantTx, id: Uuid, change: Triage) -> Result<Item, InboxError> {
    let (decided, priority) = match change.priority {
        Decision::Unchanged => (false, None),
        Decision::Policy => (true, None),
        Decision::User(priority @ 1..=4) => (true, Some(priority)),
        Decision::User(_) => return Err(InboxError::Priority),
    };
    sqlx::query(
        "UPDATE app.tenant_items SET status = coalesce($2, status),
             user_priority = CASE WHEN $3 THEN $4 ELSE user_priority END
         WHERE item_id = $1",
    )
    .bind(id)
    .bind(change.status)
    .bind(decided)
    .bind(priority)
    .execute(&mut **tx)
    .await?;
    select(tx, &[id]).await?.pop().ok_or(InboxError::NotFound)
}

/// # Errors
/// If the database is unavailable.
pub async fn unread(tx: &mut TenantTx) -> Result<Unread, InboxError> {
    let mut count = async |condition: &str| -> Result<i64, sqlx::Error> {
        let sql = format!(
            "SELECT count(*) FROM (SELECT FROM app.tenant_items t
             WHERE t.status = 'unread' AND NOT t.filed AND {NOT_A_COPY}
               AND t.shown_priority {condition} LIMIT $1) few"
        );
        sqlx::query_scalar(AssertSqlSafe(sql))
            .bind(MOST_COUNTED)
            .fetch_one(&mut **tx)
            .await
    };
    Ok(Unread {
        p1: count("= 1").await?,
        p2: count("= 2").await?,
        p3: count("= 3").await?,
        waiting: count("IS NULL").await?,
    })
}

/// # Errors
/// If the database is unavailable.
pub async fn digest(tx: &mut TenantTx) -> Result<Digest, InboxError> {
    Ok(Digest {
        daily: section(tx, 2, days_ago(1), None, false).await?,
        weekly: section(tx, 3, days_ago(7), None, false).await?,
    })
}

fn days_ago(days: i64) -> OffsetDateTime {
    OffsetDateTime::now_utc() - Duration::days(days)
}

/// What arrived between two digests and is still unread.
///
/// # Errors
/// If the database is unavailable.
pub async fn unread_between(
    tx: &mut TenantTx,
    priority: i16,
    from: OffsetDateTime,
    until: OffsetDateTime,
) -> Result<Section, InboxError> {
    section(tx, priority, from, Some(until), true).await
}

async fn section(
    tx: &mut TenantTx,
    priority: i16,
    from: OffsetDateTime,
    until: Option<OffsetDateTime>,
    unread: bool,
) -> Result<Section, InboxError> {
    let wanted = format!(
        "NOT t.filed AND {NOT_A_COPY} AND t.shown_priority = $1
         AND t.delivered_at > $2 AND t.delivered_at <= coalesce($3, 'infinity')
         AND (NOT $4 OR t.status = 'unread')"
    );
    let total = format!(
        "SELECT count(*) FROM (SELECT FROM app.tenant_items t WHERE {wanted} LIMIT $5) few"
    );
    let total = sqlx::query_scalar(AssertSqlSafe(total))
        .bind(priority)
        .bind(from)
        .bind(until)
        .bind(unread)
        .bind(MOST_COUNTED)
        .fetch_one(&mut **tx)
        .await?;
    let best =
        format!("{ITEMS} WHERE {wanted} ORDER BY t.score DESC, t.delivered_at DESC, i.id LIMIT $5");
    let items = sqlx::query_as(AssertSqlSafe(best))
        .bind(priority)
        .bind(from)
        .bind(until)
        .bind(unread)
        .bind(PAGE)
        .fetch_all(&mut **tx)
        .await?;
    Ok(Section { total, items })
}

/// Every feed the tenant has anything from, subscribed to or not.
///
/// # Errors
/// If the database is unavailable.
pub async fn feeds(tx: &mut TenantTx) -> Result<Vec<Uuid>, InboxError> {
    // Steps from one feed to the next instead of reading every row.
    Ok(sqlx::query_scalar(
        "WITH RECURSIVE known AS (
             (SELECT feed_id FROM app.tenant_items WHERE tenant_id = $1 ORDER BY feed_id LIMIT 1)
             UNION ALL
             SELECT (SELECT t.feed_id FROM app.tenant_items t
                     WHERE t.tenant_id = $1 AND t.feed_id > k.feed_id ORDER BY t.feed_id LIMIT 1)
             FROM known k WHERE k.feed_id IS NOT NULL)
         SELECT feed_id FROM known WHERE feed_id IS NOT NULL",
    )
    .bind(tx.tenant())
    .fetch_all(&mut **tx)
    .await?)
}

/// The first item of the inbox.
///
/// # Errors
/// If the database is unavailable.
pub async fn newest(tx: &mut TenantTx) -> Result<Option<Uuid>, InboxError> {
    let sql = format!(
        "SELECT i.id FROM app.tenant_items t JOIN app.items i ON i.id = t.item_id
         WHERE NOT t.filed AND {NOT_A_COPY} {NEWEST_FIRST} LIMIT 1"
    );
    Ok(sqlx::query_scalar(AssertSqlSafe(sql))
        .fetch_optional(&mut **tx)
        .await?)
}
