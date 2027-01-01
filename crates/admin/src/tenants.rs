//! Tenants: who they are, what they use, their plan, key and end.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use feed_auth::AuthError;
use feed_db::{TenantTx, audit, keystore};
use feed_web::error::ApiError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{AssertSqlSafe, FromRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    Console,
    access::{Operator, record},
};

const PAGE: i64 = 50;

#[derive(Deserialize)]
pub struct Wanted {
    /// Part of somebody's email address, or the tenant's id.
    #[serde(default)]
    q: String,
    /// Continue after this tenant.
    after: Option<Uuid>,
}

#[derive(FromRow, Serialize)]
pub struct Tenant {
    id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    plan: String,
    /// Set here, whatever is paid.
    plan_fixed: bool,
    /// `active`, `grace`, `read_only` or `paused`.
    status: String,
    owner: Option<String>,
    people: i64,
    sources: i64,
    /// Of today, which starts at midnight UTC.
    items_today: i64,
    model_calls_today: i32,
}

/// One that was deleted does not exist any more, even if rows are left.
const TENANTS: &str = "
SELECT t.id, t.created_at, t.plan, t.plan_fixed, t.status,
       (SELECT u.email FROM app.users u WHERE u.tenant_id = t.id AND u.role <> 'member'
        ORDER BY u.created_at LIMIT 1) AS owner,
       (SELECT count(*) FROM app.users u WHERE u.tenant_id = t.id) AS people,
       (SELECT count(*) FROM app.subscriptions s WHERE s.tenant_id = t.id) AS sources,
       (SELECT coalesce(sum(i.items), 0) FROM app.item_usage i
        WHERE i.tenant_id = t.id AND i.day = app.today()) AS items_today,
       coalesce((SELECT m.calls FROM app.model_usage m
                 WHERE m.tenant_id = t.id AND m.day = app.today()), 0) AS model_calls_today
FROM app.tenants t WHERE t.deleted_at IS NULL";

/// Newest first.
pub async fn list(
    State(console): State<Arc<Console>>,
    _: Operator,
    Query(wanted): Query<Wanted>,
) -> Result<Json<Vec<Tenant>>, ApiError> {
    let sql = format!(
        "{TENANTS}
         AND ($1 = '' OR t.id::text = $1 OR EXISTS (
             SELECT FROM app.users u WHERE u.tenant_id = t.id AND strpos(u.email, $1) > 0))
         AND ($2::uuid IS NULL
              OR (t.created_at, t.id) < (SELECT l.created_at, l.id FROM app.tenants l WHERE l.id = $2))
         ORDER BY t.created_at DESC, t.id DESC LIMIT $3"
    );
    let found = sqlx::query_as(AssertSqlSafe(sql))
        .bind(wanted.q.trim().to_lowercase())
        .bind(wanted.after)
        .bind(PAGE)
        .fetch_all(&console.pool)
        .await?;
    Ok(Json(found))
}

#[derive(FromRow, Serialize)]
struct Person {
    email: String,
    role: String,
    verified: bool,
    second_factor: bool,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    last_seen_at: Option<OffsetDateTime>,
}

#[derive(FromRow, Serialize)]
struct More {
    sources_suspended: i64,
    sources_limit: i32,
    items_limit: i32,
    seats_limit: i32,
    model_calls_month: i64,
    own_model: bool,
    /// The plan that is paid for.
    paid_plan: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    renews_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    ends_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    unpaid_since: Option<OffsetDateTime>,
    customer: Option<String>,
    key_version: Option<i32>,
    #[serde(with = "time::serde::rfc3339::option")]
    key_created_at: Option<OffsetDateTime>,
}

#[derive(Serialize)]
pub struct Detail {
    #[serde(flatten)]
    tenant: Tenant,
    #[serde(flatten)]
    more: More,
    members: Vec<Person>,
}

async fn find(console: &Console, id: Uuid) -> Result<Tenant, ApiError> {
    sqlx::query_as(AssertSqlSafe(format!("{TENANTS} AND t.id = $1")))
        .bind(id)
        .fetch_optional(&console.pool)
        .await?
        .ok_or(ApiError::NotFound)
}

/// Everything about one tenant. Looking is recorded too: these are people's
/// addresses.
pub async fn detail(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Path(id): Path<Uuid>,
) -> Result<Json<Detail>, ApiError> {
    let tenant = find(&console, id).await?;
    record(&console, &session, "tenant.viewed", json!({ "tenant": id })).await?;
    let more = sqlx::query_as(
        "SELECT (SELECT count(*) FROM app.subscriptions s
                 WHERE s.tenant_id = t.id AND s.suspended) AS sources_suspended,
                p.sources AS sources_limit, p.items_per_day AS items_limit, p.seats AS seats_limit,
                (SELECT coalesce(sum(m.calls), 0) FROM app.model_usage m
                 WHERE m.tenant_id = t.id AND m.day > app.today() - 30) AS model_calls_month,
                EXISTS (SELECT FROM app.model_settings m WHERE m.tenant_id = t.id) AS own_model,
                b.plan AS paid_plan, b.renews_at, b.ends_at, b.unpaid_since,
                t.stripe_customer_id AS customer,
                k.version AS key_version, k.created_at AS key_created_at
         FROM app.tenants t JOIN app.plans p ON p.name = t.plan
         LEFT JOIN app.billing b ON b.tenant_id = t.id
         LEFT JOIN LATERAL (SELECT k.version, k.created_at FROM keystore.tenant_keys k
                            WHERE k.tenant_id = t.id ORDER BY k.version DESC LIMIT 1) k ON true
         WHERE t.id = $1",
    )
    .bind(id)
    .fetch_optional(&console.pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    let members = sqlx::query_as(
        "SELECT u.email, u.role, u.verified_at IS NOT NULL AS verified,
                u.totp_secret IS NOT NULL AS second_factor, u.created_at,
                (SELECT max(s.last_seen_at) FROM app.sessions s WHERE s.user_id = u.id) AS last_seen_at
         FROM app.users u WHERE u.tenant_id = $1 ORDER BY u.created_at",
    )
    .bind(id)
    .fetch_all(&console.pool)
    .await?;
    Ok(Json(Detail {
        tenant,
        more,
        members,
    }))
}

#[derive(Deserialize)]
pub struct NewPlan {
    /// `null` for the one that is paid for, or else Free.
    plan: Option<String>,
}

pub async fn set_plan(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Path(id): Path<Uuid>,
    Json(NewPlan { plan }): Json<NewPlan>,
) -> Result<StatusCode, ApiError> {
    let mut tx = TenantTx::begin(&console.pool, id).await?;
    if let Some(plan) = &plan {
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT FROM app.plans WHERE name = $1)")
                .bind(plan)
                .fetch_one(&mut *tx)
                .await?;
        if !known {
            return Err(ApiError::Other(StatusCode::UNPROCESSABLE_ENTITY, "plan"));
        }
    }
    // Writes to the tenant's own log, too.
    let done: bool = sqlx::query_scalar("SELECT app.set_plan($1, $2)")
        .bind(id)
        .bind(&plan)
        .fetch_one(&mut *tx)
        .await?;
    if !done {
        return Err(ApiError::NotFound);
    }
    let details = json!({ "tenant": id, "plan": plan });
    audit::record_for_operator(&mut tx, "tenant.plan_set", session.actor(), details).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Gives the tenant a new data key.
pub async fn rotate_key(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    find(&console, id).await?;
    let mut tx = TenantTx::begin(&console.pool, id).await?;
    let version = keystore::rotate(&mut tx, &console.ring)
        .await
        .map_err(AuthError::from)?;
    let by = session.actor();
    audit::record(&mut tx, "key.rotated", by, json!({ "version": version })).await?;
    let details = json!({ "tenant": id, "version": version });
    audit::record_for_operator(&mut tx, "tenant.key_rotated", by, details).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Confirmation {
    /// The owner's address, typed by hand.
    owner: String,
}

/// Ends a tenant for good: what they pay for, their accounts and their key at
/// once, all else within the next minutes.
pub async fn delete(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Path(id): Path<Uuid>,
    Json(Confirmation { owner }): Json<Confirmation>,
) -> Result<StatusCode, ApiError> {
    let tenant = find(&console, id).await?;
    let expected = tenant.owner.unwrap_or_else(|| id.to_string());
    if owner.trim().to_lowercase() != expected {
        return Err(ApiError::Other(
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirmation",
        ));
    }
    let (customer, superadmin): (Option<String>, bool) = sqlx::query_as(
        "SELECT t.stripe_customer_id, EXISTS (
             SELECT FROM app.users u WHERE u.tenant_id = t.id AND u.role = 'superadmin')
         FROM app.tenants t WHERE t.id = $1",
    )
    .bind(id)
    .fetch_one(&console.pool)
    .await?;
    if superadmin {
        return Err(ApiError::Other(StatusCode::CONFLICT, "has_superadmin"));
    }
    if customer.is_some() && console.shop.is_none() {
        return Err(ApiError::Other(StatusCode::CONFLICT, "no_billing"));
    }
    let mut tx = TenantTx::begin(&console.pool, id).await?;
    // From here on they cannot order anything any more. If Stripe fails, nothing
    // has happened.
    let done: bool = sqlx::query_scalar("SELECT app.delete_tenant($1, $2)")
        .bind(id)
        .bind(&customer)
        .fetch_one(&mut *tx)
        .await?;
    if !done {
        return Err(AuthError::Conflict.into());
    }
    if let (Some(shop), Some(customer)) = (&console.shop, &customer) {
        shop.forget(customer).await?;
    }
    // Their log goes, too. This is what it ended with, as is in the service's log.
    let last: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, encode(hash, 'hex') FROM app.audit_log
         WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let last = last.map(|(seq, hash)| json!({ "seq": seq, "hash": hash }));
    let details = json!({ "tenant": id, "log_ended_with": last });
    audit::record_for_operator(&mut tx, "tenant.deleted", session.actor(), details).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
