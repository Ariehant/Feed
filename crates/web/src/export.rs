//! `/api/export`: everything a workspace has, as one JSON document.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use feed_db::{TenantTx, audit};
use futures_util::stream;
use serde_json::json;
use sqlx::PgPool;
use tower_http::set_header::SetResponseHeaderLayer;
use uuid::Uuid;

use crate::{
    AppState,
    error::ApiError,
    extract::Owner,
    feeds::{begin, commit},
};

/// Rows per transaction. So neither a slow reader nor a big workspace keeps a
/// connection for long, or more than a little in memory.
const PAGE: i64 = 1000;

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/export", get(export))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

/// Keys and addresses of channels are left out: they cannot be read back.
const HEAD: &str = "
SELECT json_build_object(
    'exported_at', now(),
    'workspace', (SELECT json_build_object('name', name, 'plan', plan, 'status', status,
                                           'created_at', created_at) FROM app.tenants),
    'people', (SELECT coalesce(json_agg(json_build_object(
        'email', email, 'role', role, 'second_factor', totp_secret IS NOT NULL, 'push_by_email', push_email,
        'joined_at', created_at) ORDER BY created_at), '[]') FROM app.users),
    'invitations', (SELECT coalesce(json_agg(json_build_object(
        'email', email, 'expires_at', expires_at) ORDER BY expires_at), '[]') FROM app.invitations),
    'sources', (SELECT coalesce(json_agg(json_build_object(
        'id', f.id, 'address', f.url, 'title', f.title, 'enabled', s.enabled, 'always_p1', s.allowlisted,
        'every_minutes', extract(epoch FROM s.poll_override) / 60, 'added_at', s.created_at)
        ORDER BY s.created_at), '[]') FROM app.subscriptions s JOIN app.feeds f ON f.id = s.feed_id),
    'keywords', (SELECT coalesce((SELECT keywords FROM app.policies), '{}')),
    'own_model', (SELECT json_build_object('endpoint', endpoint, 'model', model) FROM app.model_settings),
    'push', (SELECT coalesce(json_agg(json_build_object('channel', kind, 'set_up_at', created_at)), '[]')
             FROM app.push_channels),
    'digests', (SELECT json_build_object('time_zone', time_zone, 'hour', hour) FROM app.push_schedule)
)::text";

const ITEMS: &str = "
SELECT t.item_id, json_build_object(
    'id', t.item_id, 'title', i.title, 'address', i.url, 'source', t.feed_id, 'published_at', i.published_at,
    'delivered_at', t.delivered_at, 'status', t.status, 'priority', t.shown_priority,
    'set_by_hand', t.user_priority IS NOT NULL, 'score', t.score, 'copy_of', t.duplicate_of,
    'kind', CASE WHEN t.own_model THEN o.tier ELSE c.tier END,
    'summary', CASE WHEN t.own_model THEN o.summary ELSE c.summary END,
    'entities', CASE WHEN t.own_model THEN o.entities ELSE c.entities END)::text
FROM app.tenant_items t JOIN app.items i ON i.id = t.item_id
LEFT JOIN app.classifications c ON c.item_id = t.item_id
LEFT JOIN app.tenant_classifications o ON o.item_id = t.item_id AND o.tenant_id = t.tenant_id
WHERE t.tenant_id = $1 AND t.item_id > $2 ORDER BY t.item_id LIMIT $3";

const AUDIT: &str = "
SELECT seq, json_build_object(
    'seq', seq, 'at', at, 'by', actor_kind, 'email', actor_email, 'ip', host(ip), 'action', action,
    'details', details, 'hash', encode(hash, 'hex'))::text
FROM app.audit_log WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT $3";

/// What comes next.
enum Part {
    Items(Uuid),
    Audit(i64),
    Done,
}

async fn export(
    State(state): AppStateRef,
    Owner(session): Owner,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // A link somewhere else must not put everything into a file on somebody's disk.
    let from = headers.get("sec-fetch-site");
    if from.is_some_and(|from| from != "same-origin" && from != "none") {
        return Err(ApiError::Csrf);
    }
    state.auth.count_export(&session).await?;
    let tenant = session.tenant_id;
    let mut tx = begin(&state, tenant).await?;
    let mut head: String = sqlx::query_scalar(HEAD).fetch_one(&mut *tx).await?;
    audit::record(&mut tx, "data.exported", session.actor(), json!({})).await?;
    commit(tx).await?;
    // The object goes on.
    head.pop();
    head.push_str(", \"items\": [");

    let pool = state.pool.clone();
    let rest = stream::try_unfold(Part::Items(Uuid::nil()), move |part| {
        let pool = pool.clone();
        async move {
            let next = next(&pool, tenant, part).await;
            // The reader sees a broken transfer, not a document that looks whole.
            next.inspect_err(|error| tracing::error!(%error, "export failed"))
        }
    });
    let body = futures_util::StreamExt::chain(stream::iter([Ok(Bytes::from(head))]), rest);
    let headers = [
        (header::CONTENT_TYPE, "application/json"),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"feed-export.json\"",
        ),
    ];
    Ok((headers, Body::from_stream(body)).into_response())
}

async fn next(
    pool: &PgPool,
    tenant: Uuid,
    part: Part,
) -> Result<Option<(Bytes, Part)>, sqlx::Error> {
    let mut tx = TenantTx::begin(pool, tenant).await?;
    let (text, next) = match part {
        Part::Items(after) => {
            let rows: Vec<(Uuid, String)> = sqlx::query_as(ITEMS)
                .bind(tenant)
                .bind(after)
                .bind(PAGE)
                .fetch_all(&mut *tx)
                .await?;
            let text = lines(&rows, after.is_nil());
            match rows.last() {
                Some((last, _)) => (text, Part::Items(*last)),
                None => ("], \"audit\": [".to_owned(), Part::Audit(0)),
            }
        }
        Part::Audit(after) => {
            let rows: Vec<(i64, String)> = sqlx::query_as(AUDIT)
                .bind(tenant)
                .bind(after)
                .bind(PAGE)
                .fetch_all(&mut *tx)
                .await?;
            let text = lines(&rows, after == 0);
            match rows.last() {
                Some((last, _)) => (text, Part::Audit(*last)),
                None => ("]}\n".to_owned(), Part::Done),
            }
        }
        Part::Done => return Ok(None),
    };
    Ok(Some((Bytes::from(text), next)))
}

/// Elements of a list, which may have begun before.
fn lines<K>(rows: &[(K, String)], first: bool) -> String {
    let mut text = String::new();
    for (index, (_, row)) in rows.iter().enumerate() {
        text.push_str(if first && index == 0 { "\n" } else { ",\n" });
        text.push_str(row);
    }
    text
}
