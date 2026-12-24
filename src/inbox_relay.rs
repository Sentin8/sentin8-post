// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Post
// SPDX-License-Identifier: Apache-2.0

//! Post inbox relay - drains `inbox` and delivers messages.
//!
//! Uses the same hybrid LISTEN/NOTIFY + safety poll model as Bus.
//! An `AFTER INSERT` trigger on `inbox` fires `pg_notify('post_inbox_changed', '')`.
//! The relay's `PgListener` wakes immediately (millisecond latency).
//! A 5s safety poll catches missed notifications and handles crash recovery.
//!
//! For each undelivered message, the relay:
//! 1. Creates a "View" channel delivery (always available, instant).
//! 2. Produces a `notification.received` event to Bus (fire-and-forget)
//! so BFF's SSE consumer pushes it to the user's app.
//! 3. Attempts the external channels (email/sms/push/web_push/mail - v1
//! stubs); a failure schedules the next attempt on the design backoff
//! curve (1s, 5s, 30s, 2min, 10min) and lands the delivery in `post.dlq`
//! when the retry budget is exhausted (post DESIGN §10).
//! 4. Marks the message delivered once every applicable channel is
//! terminal (sent/dlq) - a scheduled retry keeps it pending.

use std::time::Duration;

use chrono::Timelike;
use sentin8::bus::contracts::ProduceRequest;
use sqlx::Row;
use tokio::time::{timeout, Instant};

/// Backoff curve for failed external-channel deliveries, in seconds
/// (post DESIGN §10: 1s, 5s, 30s, 2min, 10min → DLQ).
const RETRY_DELAY_SECS: [i64; 5] = [1, 5, 30, 120, 600];

/// Wait before retry attempt `n` (0-based): the design backoff curve;
/// indices past the curve repeat the final 10-minute step.
fn retry_delay_secs(n: usize) -> i64 {
    RETRY_DELAY_SECS[n.min(RETRY_DELAY_SECS.len() - 1)]
}

/// Retry budget for a delivery row: its own `max_retries`, capped by the
/// design curve length - a row may only LOWER the curve budget
/// (post DESIGN §10).
fn retry_budget(max_retries: i32) -> usize {
    (max_retries.max(0) as usize).min(RETRY_DELAY_SECS.len())
}

/// Spawn the inbox relay as a background task.
/// Spawn it.
pub fn spawn(pool: sqlx::PgPool, bus: sentin8::bus::client::BusClient, listener_dsn: String) {
    tokio::spawn(async move {
        run(pool, bus, listener_dsn).await;
    });
}

/// Run the relay loop forever.
async fn run(pool: sqlx::PgPool, bus: sentin8::bus::client::BusClient, listener_dsn: String) {
    tracing::info!("post inbox relay started (LISTEN/NOTIFY + 5s safety poll)");

    let batch_size: i64 = 50;
    let safety_poll = Duration::from_secs(5);

    let conn_str = listener_dsn;
    let mut listener = match sqlx::postgres::PgListener::connect(&conn_str).await {
        Ok(l) => {
            tracing::info!("post inbox relay LISTEN on post_inbox_changed");
            l
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to start PgListener - falling back to poll-only");
            run_poll_only(pool, bus, safety_poll, batch_size).await;
            return;
        }
    };

    if let Err(e) = listener.listen("post_inbox_changed").await {
        tracing::error!(error = %e, "failed to LISTEN on post_inbox_changed - falling back to poll-only");
        run_poll_only(pool, bus, safety_poll, batch_size).await;
        return;
    }

    // Drain any messages inserted before the relay started (crash recovery).
    let _ = drain(&pool, &bus, batch_size).await;
    let _ = drain_retries(&pool, batch_size).await;

    let mut next_poll = Instant::now() + safety_poll;

    loop {
        let remaining = next_poll.saturating_duration_since(Instant::now());

        let _notified = match timeout(remaining, listener.recv()).await {
            Ok(Ok(notification)) => {
                tracing::debug!(payload = %notification.payload(), "post inbox NOTIFY received");
                true
            }
            Ok(Err(e)) => {
                tracing::error!(error = %e, "PgListener error - will reconnect");
                tokio::time::sleep(Duration::from_secs(1)).await;
                match sqlx::postgres::PgListener::connect(&conn_str).await {
                    Ok(new_listener) => {
                        listener = new_listener;
                        let _ = listener.listen("post_inbox_changed").await;
                    }
                    Err(e2) => {
                        tracing::error!(error = %e2, "PgListener reconnect failed");
                    }
                }
                false
            }
            Err(_) => true,
        };

        match drain(&pool, &bus, batch_size).await {
            Ok(n) => {
                if n > 0 {
                    tracing::debug!(drained = n, "post inbox relay drained batch");
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "post inbox relay drain error");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        if let Err(e) = drain_retries(&pool, batch_size).await {
            tracing::error!(error = %e, "post inbox relay retry-drain error");
        }

        next_poll = Instant::now() + safety_poll;
    }
}

/// Poll-only fallback mode.
async fn run_poll_only(
    pool: sqlx::PgPool,
    bus: sentin8::bus::client::BusClient,
    poll_interval: Duration,
    batch_size: i64,
) {
    tracing::warn!("post inbox relay running in poll-only mode");
    loop {
        match drain(&pool, &bus, batch_size).await {
            Ok(n) => {
                if n == 0 {
                    tokio::time::sleep(poll_interval).await;
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "post inbox relay error");
                tokio::time::sleep(poll_interval).await;
            }
        }
        if let Err(e) = drain_retries(&pool, batch_size).await {
            tracing::error!(error = %e, "post inbox relay retry-drain error");
        }
    }
}

/// Drain one batch of undelivered messages.
///
/// RLS: `post.inbox` is FORCE-RLS'd on (context_initialized, env_id) and
/// the relay task has no tenant context of its own - the same silent-drain
/// incident class the outbox relay hit (crates/bus/outbox §6.7). Rows are
/// therefore collected context-free and processed under per-row
/// tenant-context transactions (`sentin8_set_tenant_context` on the SAME
/// connection as every query, post DESIGN §5).
async fn drain(
    pool: &sqlx::PgPool,
    bus: &sentin8::bus::client::BusClient,
    batch_size: i64,
) -> Result<usize, sqlx::Error> {
    // Collect undelivered ids: the owner-side SECURITY DEFINER helper
    // returns the envs that have undelivered rows; the inbox JOIN itself
    // still runs under that env's tenant context (FORCE RLS). The ids are
    // then drained under the same context (post DESIGN §5).
    let mut ids: Vec<(uuid::Uuid, uuid::Uuid)> = Vec::new();
    let envs: Vec<uuid::Uuid> = sqlx::query_scalar("SELECT env_id FROM post_undelivered_envs()")
        .fetch_all(pool)
        .await?;
    for env_id in envs {
        let mut tx = pool.begin().await?;
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        let batch = sqlx::query(
            "SELECT id, env_id FROM inbox WHERE delivered = false ORDER BY created_at LIMIT $1",
        )
        .bind(batch_size)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        ids.extend(batch.into_iter().map(|r| {
            (
                r.get::<uuid::Uuid, _>("id"),
                r.get::<uuid::Uuid, _>("env_id"),
            )
        }));
        if ids.len() >= batch_size as usize {
            break;
        }
    }

    let count = ids.len();
    for (id, env_id) in ids {
        let row = match drain_one(pool, id, env_id).await {
            Ok(Some(row)) => row,
            Ok(None) => continue, // row vanished between SELECT and read
            Err(e) => {
                tracing::warn!(error = %e, message_id = %id, "post inbox relay row read failed - retried next pass");
                continue;
            }
        };
        let category: String = row.get("category");
        let recipient_user_id: Option<uuid::Uuid> = row.get("recipient_user_id");
        let subject: String = row.get("subject");
        let body: String = row.get("body");
        let metadata: serde_json::Value = row.get("metadata");
        let recipient_email: Option<String> = row.get("recipient_email");
        // SMS recipient: the inbox row's `recipient_phone` column, with the
        // producer's `metadata.recipient_phone` as the compatibility source.
        let recipient_phone: Option<String> =
            row.try_get("recipient_phone").ok().flatten().or_else(|| {
                metadata
                    .get("recipient_phone")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });

        // 1. Create "View" channel delivery (always succeeds, record of
        // truth). Dedupe on (inbox_id, channel): an inbox row with a
        // scheduled external retry is re-selected undelivered, and the
        // view row must not be duplicated (post DESIGN §5 idempotency).
        let mut tx = pool.begin().await?;
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        sqlx::query(
            r#"INSERT INTO deliveries (inbox_id, env_id, channel, status, delivered_at)
               VALUES ($1, $2, 'view', 'delivered', now())
               ON CONFLICT DO NOTHING"#,
        )
        .bind(id)
        .bind(env_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        // 2. Produce notification.received to Bus (fire-and-forget).
        // Include the updated unread count for the recipient so BFF's SSE
        // consumer can set the badge without a separate API call.
        let unread_count = if let Some(uid) = recipient_user_id {
            let mut tx = pool.begin().await?;
            let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
                .bind(env_id)
                .execute(&mut *tx)
                .await;
            let n = sqlx::query_scalar::<_, i64>(
                r#"SELECT COUNT(*) FROM inbox
                    WHERE env_id = $1 AND recipient_user_id = $2
                      AND read_at IS NULL"#,
            )
            .bind(env_id)
            .bind(uid)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(0);
            tx.commit().await?;
            n
        } else {
            0
        };

        let notification_payload = serde_json::json!({
            "user_id": recipient_user_id,
            "title": subject,
            "body": body,
            "category": category,
            "resource_type": "message",
            "resource_id": id,
            "metadata": metadata,
            "unread_count": unread_count,
        });

        // The relay is a background task - it produces on behalf of the
        // service itself (M2M token), not the original user. The
        // publisher_id_token is the relay's M2M token if available;
        // publisher_subject is the service name for audit.
        //
        // `env_id: None` produced into the RELAY's own (system) stream -
        // `bus:{system}:notifications` - so the recipient's env stream never
        // saw the event and no app ever received the live push: the CIBA
        // approval request landed in Post's View inbox but the customer's
        // app stayed silent until the next manual refresh. The notification
        // belongs to the RECIPIENT's env: declare it (the consume twin
        // `bus:{env_id}:notifications` is what the BFF's per-user session
        // consumes).
        let produce_req = ProduceRequest {
            stream_family: "notifications".into(),
            env_id: Some(env_id),
            event_type: "sentin8:notification:received".into(),
            payload: notification_payload,
            correlation_id: None,
            idempotency_key: Some(id.to_string()),
            publisher_id_token: None, // Relay M2M token - set if available
            publisher_subject: Some("sentin8:post".into()),
        };
        if let Err(e) = bus.produce(&produce_req).await {
            tracing::debug!(error = %e, message_id = %id, "post: notification produce failed (fire-and-forget)");
        }

        // 3. Attempt the external channels (stub providers - post DESIGN
        // §10; the real adapters replace the stubs in place later).
        // Preference filter (POST-5): a recipient who muted this category
        // (or is inside their quiet-hours window) skips the external
        // channels - the View channel (in-app, step 1) always delivered,
        // so the record of truth is never lost (post DESIGN §10).
        let prefs = user_delivery_preferences(pool, env_id, recipient_user_id).await;
        if let Some(prefs) = &prefs {
            if prefs.muted.iter().any(|c| c == &category) {
                tracing::debug!(message_id = %id, category = %category, "post: category muted by recipient - external channels skipped");
                finalize_inbox(pool, id, env_id).await?;
                continue;
            }
            if prefs.quiet_now {
                tracing::debug!(message_id = %id, category = %category, "post: recipient in quiet hours - external channels deferred (view delivered)");
                finalize_inbox(pool, id, env_id).await?;
                continue;
            }
        }
        if let Err(e) = attempt_external_delivery(
            pool,
            id,
            env_id,
            &category,
            recipient_email.as_deref(),
            recipient_phone.as_deref(),
            prefs.as_ref(),
            &metadata,
        )
        .await
        {
            tracing::warn!(error = %e, message_id = %id, "post: external delivery attempt failed - retried next pass");
            continue;
        }

        // 4. Mark delivered ONLY when every applicable channel is terminal
        // - a scheduled retry keeps the row pending in queries.
        finalize_inbox(pool, id, env_id).await?;
    }
    Ok(count)
}

/// Read one inbox row's delivery-relevant fields (context-bound tx).
/// Returns `None` when the row vanished between the outer SELECT and here.
async fn drain_one(
    pool: &sqlx::PgPool,
    id: uuid::Uuid,
    env_id: uuid::Uuid,
) -> Result<Option<sqlx::postgres::PgRow>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let row = sqlx::query(
        r#"SELECT id, env_id, message_type, category,
                  recipient_user_id, recipient_email, recipient_phone,
                  subject, body, metadata
             FROM inbox
            WHERE id = $1 AND env_id = $2 AND delivered = false"#,
    )
    .bind(id)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await;
    let out = match row {
        Ok(r) => r,
        Err(e) => {
            tx.rollback().await?;
            return Err(e);
        }
    };
    tx.commit().await?;
    Ok(out)
}

/// Mark the inbox row delivered only when EVERY delivery row is terminal
/// (`sent`/`delivered`/`dlq`) - any `pending` row (a scheduled retry)
/// keeps the message pending in queries (post DESIGN §10).
async fn finalize_inbox(
    pool: &sqlx::PgPool,
    id: uuid::Uuid,
    env_id: uuid::Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM deliveries WHERE inbox_id = $1 AND status = 'pending'",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if pending == 0 {
        sqlx::query("UPDATE inbox SET delivered = true, delivered_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// A recipient's resolved delivery preferences (POST-5).
struct UserPreferences {
    /// Categories the recipient muted - external channels skip them.
    muted: Vec<String>,
    /// True when the current hour falls inside the recipient's quiet-hours
    /// window (`quiet_hours_start..quiet_hours_end`, UTC hours; a window
    /// crossing midnight wraps).
    quiet_now: bool,
}

/// Read one recipient's delivery preferences (POST-5). `None` = no
/// preference row (everything delivers). The read runs under the env's
/// tenant context (FORCE RLS); a DB error degrades to `None` - a
/// preferences outage must never drop notifications.
async fn user_delivery_preferences(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    user_id: Option<uuid::Uuid>,
) -> Option<UserPreferences> {
    let uid = user_id?;
    let mut tx = pool.begin().await.ok()?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .ok()?;
    let row = sqlx::query_as::<_, (Vec<String>, Option<i32>, Option<i32>)>(
        r#"SELECT muted_categories, quiet_hours_start, quiet_hours_end
             FROM notification_preferences
            WHERE env_id = $1 AND user_id = $2"#,
    )
    .bind(env_id)
    .bind(uid)
    .fetch_optional(&mut *tx)
    .await
    .ok()?;
    tx.commit().await.ok()?;
    let (muted, start, end) = row?;
    let quiet_now = match (start, end) {
        (Some(s), Some(e)) => {
            let hour = chrono::Utc::now().time().hour() as i32;
            if s <= e {
                hour >= s && hour < e
            } else {
                hour >= s || hour < e // window crosses midnight
            }
        }
        _ => false,
    };
    Some(UserPreferences { muted, quiet_now })
}

/// Render a message from `post.templates` (POST-7). Consulted when the
/// inbox row carries `metadata.template_key`; `metadata.locale` selects
/// the locale row with an `'en'` fallback. `{{var}}` substitution draws
/// from `metadata.template_vars` plus the resolved branding
/// (`primary_color`, `logo_url` from `sys.branding` - env override over
/// org base, non-empty wins; the sys cross-schema read is the declared
/// branding lookup). `Ok(None)` = no template requested/resolvable - the
/// caller falls back to the producer's literal subject/body. Best-effort:
/// a broken template never blocks delivery.
async fn render_template(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    metadata: &serde_json::Value,
) -> Result<Option<(String, String)>, sqlx::Error> {
    let Some(key) = metadata.get("template_key").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let locale = metadata
        .get("locale")
        .and_then(|v| v.as_str())
        .unwrap_or("en");
    let vars = metadata
        .get("template_vars")
        .cloned()
        .unwrap_or(serde_json::Value::Null);

    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    // Exact locale first, 'en' fallback.
    let row = sqlx::query_as::<_, (String, String)>(
        r#"SELECT subject, body FROM templates
            WHERE env_id = $1 AND template_key = $2 AND locale = $3"#,
    )
    .bind(env_id)
    .bind(key)
    .bind(locale)
    .fetch_optional(&mut *tx)
    .await?
    .or(sqlx::query_as::<_, (String, String)>(
        r#"SELECT subject, body FROM templates
            WHERE env_id = $1 AND template_key = $2 AND locale = 'en'"#,
    )
    .bind(env_id)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await?);
    // Branding resolves from sys.branding - the declared cross-schema read
    // (post README §7; platform plane, org base → env override).
    let branding: Option<(Option<String>, Option<String>)> =
        sqlx::query_as::<_, (Option<String>, Option<String>)>(
            r#"SELECT primary_color, logo_url
             FROM sys.branding
            WHERE env_id = $1 OR (env_id IS NULL AND org_id =
                  (SELECT org_id FROM sys.environments WHERE id = $1))
            ORDER BY (env_id IS NOT NULL) DESC LIMIT 1"#,
        )
        .bind(env_id)
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten();
    tx.commit().await?;

    let Some((subject_tpl, body_tpl)) = row else {
        return Ok(None);
    };
    // Merge vars: branding first (caller overrides win).
    let mut render_vars = serde_json::Map::new();
    if let Some((color, logo)) = branding {
        if let Some(c) = color.filter(|s| !s.is_empty()) {
            render_vars.insert("primary_color".into(), serde_json::Value::String(c));
        }
        if let Some(l) = logo.filter(|s| !s.is_empty()) {
            render_vars.insert("logo_url".into(), serde_json::Value::String(l));
        }
    }
    if let Some(obj) = vars.as_object() {
        for (k, v) in obj {
            render_vars.insert(k.clone(), v.clone());
        }
    }
    let render = |tpl: &str| -> String {
        let mut out = tpl.to_string();
        for (k, v) in &render_vars {
            let val = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            out = out.replace(&format!("{{{{{k}}}}}"), &val);
        }
        out
    };
    Ok(Some((render(&subject_tpl), render(&body_tpl))))
}

/// Which external gateway channels apply to a message - the dispatch
/// matrix keyed by category + recipient (`sms` rides the inbox row's
/// `recipient_phone` or `metadata.recipient_phone`; mirrored by
/// tests/integration.rs).
fn external_channels(
    category: &str,
    recipient_email: Option<&str>,
    recipient_phone: Option<&str>,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if recipient_email.is_some_and(|e| !e.is_empty()) {
        out.push("email");
    }
    if recipient_phone.is_some_and(|p| !p.is_empty()) {
        out.push("sms");
    }
    if category == "security" || category == "transaction" {
        out.push("push");
    }
    if category == "security" {
        out.push("web_push");
    }
    if category == "statement" || category == "letter" {
        out.push("mail");
    }
    out
}

/// One enabled gateway row for a channel (post DESIGN §3 `post.gateways`).
#[derive(Debug, Clone)]
pub struct GatewayRow {
    /// Which provider this row names (validated against the channel).
    pub provider: String,
    /// Non-secret provider config (`*_ref` keys hold references only).
    pub config: serde_json::Value,
}

/// Resolve the enabled gateway rows for a channel, in priority order.
///
/// Scope precedence: an env row wins over the platform (`sys`) row, and
/// rows at the same scope are ordered by their `priority` column (lower
/// first). The caller tries them in order - the first row is the primary,
/// later rows are failover targets.
///
/// The gateways table is FORCE-RLS'd on the current env, so this runs TWO
/// context-bound reads: the env's own rows under the env's context, then
/// the platform rows (which live in SYSTEM_ENV_ID) under the system
/// context.
pub async fn routes_for_channel(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    channel: &str,
) -> Result<Vec<GatewayRow>, sqlx::Error> {
    async fn read(
        pool: &sqlx::PgPool,
        ctx_env: uuid::Uuid,
        channel: &str,
    ) -> Result<Vec<(String, serde_json::Value, String)>, sqlx::Error> {
        let mut tx = pool.begin().await?;
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(ctx_env)
            .execute(&mut *tx)
            .await;
        let rows = sqlx::query(
            r#"SELECT provider, config, scope
                 FROM gateways
                WHERE channel = $1 AND is_enabled = true
                ORDER BY priority ASC, created_at ASC"#,
        )
        .bind(channel)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.get("provider"), r.get("config"), r.get("scope")))
            .collect())
    }

    let mut out = Vec::new();
    // Env-scoped rows first (the env's own configuration).
    for (provider, config, _) in read(pool, env_id, channel).await? {
        out.push(GatewayRow { provider, config });
    }
    // Then the platform-plane rows (sys/org live in SYSTEM_ENV_ID).
    if env_id != sentin8::config::SYSTEM_ENV_ID {
        for (provider, config, _) in read(pool, sentin8::config::SYSTEM_ENV_ID, channel).await? {
            out.push(GatewayRow { provider, config });
        }
    }
    Ok(out)
}

/// Attempt the external gateway channels for one inbox row.
///
/// Provider routing: each channel resolves its enabled gateway rows in
/// priority order (env before platform, `priority` ascending - post DESIGN
/// §4 "Provider adapters"). The FIRST row is the primary; if its dispatch
/// fails RETRYABLY, the next row is tried (failover), and only when every
/// eligible route fails does the delivery schedule a retry. A PERMANENT
/// failure on the primary (bad number, rejected sender) settles the
/// channel at once - failing over would not help. No enabled gateway row
/// for a channel means that channel is off (post DESIGN §10).
#[allow(clippy::too_many_arguments)]
async fn attempt_external_delivery(
    pool: &sqlx::PgPool,
    inbox_id: uuid::Uuid,
    env_id: uuid::Uuid,
    category: &str,
    recipient_email: Option<&str>,
    recipient_phone: Option<&str>,
    _prefs: Option<&UserPreferences>,
    metadata: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    let channels = external_channels(category, recipient_email, recipient_phone);
    if channels.is_empty() {
        return Ok(());
    }

    // Template rendering (POST-7): when the inbox row carries
    // `metadata.template_key` (and optionally `metadata.locale`), the
    // subject/body are rendered from `post.templates` with `{{var}}`
    // substitution - branding (`primary_color`, `logo_url`) resolves from
    // `sys.branding` into the render vars (non-empty wins, org base →
    // env override). Unresolvable template falls back to the producer's
    // literal subject/body (never blocks delivery).
    let rendered = render_delivery_content(pool, inbox_id, env_id, metadata).await;
    let (subject, body, body_format) = rendered;
    let recipient_user_id = inbox_field_uuid(pool, inbox_id, env_id, "recipient_user_id").await;
    let deep_link = metadata
        .get("deep_link")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let message = crate::providers::OutboundMessage {
        inbox_id,
        subject: subject.clone(),
        body: body.clone(),
        body_format,
        recipient_email: recipient_email.map(str::to_string),
        recipient_phone: recipient_phone.map(str::to_string),
        recipient_user_id,
        deep_link,
    };

    for channel in channels {
        let routes = routes_for_channel(pool, env_id, channel).await?;
        if routes.is_empty() {
            // No gateway for this channel: the channel is off.
            continue;
        }
        // ONE delivery-row claim per channel pass: the attempt count is
        // stamped once here, so a failover across routes is still one
        // attempt (a route that cannot deliver is not three retries).
        let Some(delivery_id) = claim_delivery_row(pool, env_id, channel, inbox_id).await? else {
            continue; // budget spent or already terminal
        };
        // Try the routes in priority order. The last failure is what the
        // retry/DLQ schedule sees.
        let mut last_error: Option<crate::providers::ProviderError> = None;
        let mut settled = false;
        for gateway in &routes {
            match dispatch_to_provider(pool, env_id, channel, gateway, &message).await {
                Ok(receipt) => {
                    mark_delivery_sent(pool, env_id, delivery_id, &receipt).await?;
                    tracing::debug!(message_id = %inbox_id, channel = %channel, provider = %gateway.provider, "post: external delivery accepted");
                    settled = true;
                    break;
                }
                Err(err) => {
                    tracing::warn!(message_id = %inbox_id, channel = %channel, provider = %gateway.provider, error = %err, "post: external delivery attempt failed");
                    // Retryable -> failover to the next route. Permanent ->
                    // failover cannot fix a rejected recipient, settle now.
                    let retryable = crate::providers::is_retryable(&err);
                    last_error = Some(err);
                    if !retryable {
                        break;
                    }
                }
            }
        }
        if !settled {
            if let Some(err) = last_error {
                let permanent = !crate::providers::is_retryable(&err);
                let err = err.to_string();
                schedule_retry_or_dlq(pool, inbox_id, env_id, channel, &err, permanent).await?;
            }
        }
    }
    Ok(())
}

/// Ensure the `(inbox_id, channel)` delivery row exists and stamp ONE
/// in-flight attempt. Returns `None` when the row is terminal or its retry
/// budget is spent (a stray from a concurrent pass - nothing to dispatch).
async fn claim_delivery_row(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    channel: &str,
    inbox_id: uuid::Uuid,
) -> Result<Option<uuid::Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    // Upsert the delivery row - retry passes land on the SAME row the
    // first attempt created (post DESIGN §5 idempotency).
    let ensured = sqlx::query(
        r#"INSERT INTO deliveries (inbox_id, env_id, channel, status)
           VALUES ($1, $2, $3, 'pending')
           ON CONFLICT DO NOTHING
           RETURNING id"#,
    )
    .bind(inbox_id)
    .bind(env_id)
    .bind(channel)
    .fetch_optional(&mut *tx)
    .await?;
    let delivery_id: uuid::Uuid = match ensured {
        Some(id) => id.get("id"),
        None => {
            sqlx::query_scalar("SELECT id FROM deliveries WHERE inbox_id = $1 AND channel = $2")
                .bind(inbox_id)
                .bind(channel)
                .fetch_one(&mut *tx)
                .await?
        }
    };
    let row: sqlx::postgres::PgRow =
        sqlx::query("SELECT retry_count, max_retries, status FROM deliveries WHERE id = $1")
            .bind(delivery_id)
            .fetch_one(&mut *tx)
            .await?;
    let retry_count: i32 = row.get("retry_count");
    let max_retries: i32 = row.get("max_retries");
    let status: String = row.get("status");
    if status == "dlq" || status == "sent" || retry_count as usize >= retry_budget(max_retries) {
        tx.commit().await?;
        return Ok(None);
    }
    // Stamp the in-flight attempt: retry_count counts attempts MADE (1 on
    // the first dispatch) so the failure path computes the next step on the
    // curve from it (post DESIGN §10).
    let in_flight = retry_count + 1;
    sqlx::query("UPDATE deliveries SET retry_count = $2, status = 'pending' WHERE id = $1")
        .bind(delivery_id)
        .bind(in_flight)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(delivery_id))
}

/// Stamp a delivery row terminal (`sent`) with the provider's message id.
async fn mark_delivery_sent(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    delivery_id: uuid::Uuid,
    receipt: &crate::providers::ProviderReceipt,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    sqlx::query(
        r#"UPDATE deliveries
              SET status = 'sent', error = NULL, next_retry_at = NULL,
                  delivered_at = now(), gateway_message_id = $2
            WHERE id = $1"#,
    )
    .bind(delivery_id)
    .bind(receipt.provider_message_id.as_deref())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Resolve the provider adapter for a gateway row and call it.
///
/// Validation failures here (unknown provider for the channel, missing
/// non-secret config) are PERMANENT: a retry cannot change the gateway row.
async fn dispatch_to_provider(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    channel: &str,
    gateway: &GatewayRow,
    message: &crate::providers::OutboundMessage,
) -> Result<crate::providers::ProviderReceipt, crate::providers::ProviderError> {
    let kind = crate::providers::ProviderKind::parse(channel, &gateway.provider)
        .map_err(crate::providers::ProviderError::Permanent)?;
    match kind {
        crate::providers::ProviderKind::Email8 => {
            crate::providers_http::email8_send(pool, env_id, &gateway.config, message).await
        }
        crate::providers::ProviderKind::SmtpRelay => {
            crate::providers_http::smtp_relay_send(env_id, &gateway.config, message).await
        }
        crate::providers::ProviderKind::Twilio => {
            crate::providers_http::twilio_send(env_id, &gateway.config, message).await
        }
        crate::providers::ProviderKind::Sns => {
            crate::providers_http::sns_send(env_id, &gateway.config, message).await
        }
        crate::providers::ProviderKind::VoipMs => {
            crate::providers_http::voipms_send(env_id, &gateway.config, message).await
        }
        crate::providers::ProviderKind::Sentin8Sms => {
            crate::providers_http::sms_send(pool, env_id, message).await
        }
        crate::providers::ProviderKind::Sentin8Push => {
            crate::providers_http::push_send(pool, env_id, message).await
        }
    }
}

/// Schedule the next retry from the design backoff curve, or land the
/// delivery in `post.dlq` with status `dlq` when the retry budget is
/// exhausted (post DESIGN §10).
///
/// `permanent` skips the curve: a provider answered something a retry cannot
/// change (a rejected recipient, a malformed request), so the delivery goes
/// straight to the DLQ instead of burning three attempts on it.
async fn schedule_retry_or_dlq(
    pool: &sqlx::PgPool,
    inbox_id: uuid::Uuid,
    env_id: uuid::Uuid,
    channel: &str,
    err: &str,
    permanent: bool,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let row: sqlx::postgres::PgRow = sqlx::query(
        "SELECT id, retry_count, max_retries FROM deliveries WHERE inbox_id = $1 AND channel = $2",
    )
    .bind(inbox_id)
    .bind(channel)
    .fetch_one(&mut *tx)
    .await?;
    let delivery_id: uuid::Uuid = row.get("id");
    let retry_count: i32 = row.get("retry_count");
    let max_retries: i32 = row.get("max_retries");

    if permanent || retry_count as usize >= retry_budget(max_retries) {
        sqlx::query(
            r#"INSERT INTO dlq (inbox_id, env_id, channel, error, retry_count)
               VALUES ($1, $2, $3, $4, $5)"#,
        )
        .bind(inbox_id)
        .bind(env_id)
        .bind(channel)
        .bind(err)
        .bind(retry_count)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"UPDATE deliveries
                  SET status = 'dlq', error = $2, next_retry_at = NULL
                WHERE id = $1"#,
        )
        .bind(delivery_id)
        .bind(err)
        .execute(&mut *tx)
        .await?;
        tracing::warn!(message_id = %inbox_id, channel = %channel, retry_count = retry_count, permanent, "post: delivery moved to DLQ");
    } else {
        // Next delay: the curve index is the attempts made so far
        // (retry_count) - 1 attempt failed → 5s, 2 → 30s, … (post
        // DESIGN §10: 1s, 5s, 30s, 2min, 10min → DLQ).
        let delay = retry_delay_secs(retry_count as usize);
        sqlx::query(
            r#"UPDATE deliveries
                  SET status = 'pending', error = $2,
                      next_retry_at = now() + make_interval(secs => $3)
                WHERE id = $1"#,
        )
        .bind(delivery_id)
        .bind(err)
        .bind(delay)
        .execute(&mut *tx)
        .await?;
        tracing::info!(message_id = %inbox_id, channel = %channel, retry_count = retry_count, delay_secs = delay, "post: delivery retry scheduled");
    }
    tx.commit().await?;
    Ok(())
}

/// Drain one batch of due pending external deliveries
/// (`next_retry_at <= now()`) - the second half of the drain loop
/// (post DESIGN §10). Per-env context discipline as in [`drain`].
async fn drain_retries(pool: &sqlx::PgPool, batch_size: i64) -> Result<usize, sqlx::Error> {
    // Due retry rows via the owner-side SECURITY DEFINER helper (the
    // FORCE-RLS'd table is invisible to a bare context-free SELECT),
    // then re-attempt each under its own env context.
    let due: Vec<(uuid::Uuid, uuid::Uuid, String)> = sqlx::query(
        // Schema-qualified: the helper lives in post's OWN schema (SECURITY
        // DEFINER owner-side helper - post DESIGN §5); the relay role's
        // search_path resolves it, but the explicit name keeps the
        // cross-namespace contract visible at the call site.
        "SELECT inbox_id, env_id, channel FROM post.post_due_retry_rows($1)",
    )
    .bind(batch_size as i32)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| {
        (
            r.get::<uuid::Uuid, _>("inbox_id"),
            r.get::<uuid::Uuid, _>("env_id"),
            r.get::<String, _>("channel"),
        )
    })
    .collect();

    let count = due.len();
    for (inbox_id, env_id, channel) in due {
        let row = match drain_one(pool, inbox_id, env_id).await {
            Ok(Some(row)) => row,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = %e, message_id = %inbox_id, "post inbox relay retry row read failed");
                continue;
            }
        };
        let category: String = row.get("category");
        let recipient_email: Option<String> = row.get("recipient_email");
        let metadata: serde_json::Value = row.get("metadata");
        let recipient_phone: Option<String> =
            row.try_get("recipient_phone").ok().flatten().or_else(|| {
                metadata
                    .get("recipient_phone")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });

        if !external_channels(
            &category,
            recipient_email.as_deref(),
            recipient_phone.as_deref(),
        )
        .contains(&channel.as_str())
        {
            // Channel no longer applies (recipient data gone between
            // passes): settle the row so the inbox can finalize instead
            // of hot-looping on a dead channel.
            settle_skipped_channel(pool, inbox_id, env_id, &channel).await?;
            finalize_inbox(pool, inbox_id, env_id).await?;
            continue;
        }

        let rendered = render_delivery_content(pool, inbox_id, env_id, &metadata).await;
        let recipient_user_id = inbox_field_uuid(pool, inbox_id, env_id, "recipient_user_id").await;
        let message = crate::providers::OutboundMessage {
            inbox_id,
            subject: rendered.0,
            body: rendered.1,
            body_format: rendered.2,
            recipient_email: recipient_email.clone(),
            recipient_phone: recipient_phone.clone(),
            recipient_user_id,
            deep_link: metadata
                .get("deep_link")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        };

        // Retry through the same priority-ordered routes the first attempt
        // used: primary first, failover on a retryable failure, permanent
        // settles immediately.
        let routes = routes_for_channel(pool, env_id, &channel).await?;
        if routes.is_empty() {
            settle_skipped_channel(pool, inbox_id, env_id, &channel).await?;
            finalize_inbox(pool, inbox_id, env_id).await?;
            continue;
        }
        // ONE claim per retry pass (same as the first pass): failover across
        // routes counts as one attempt.
        let Some(delivery_id) = claim_delivery_row(pool, env_id, &channel, inbox_id).await? else {
            finalize_inbox(pool, inbox_id, env_id).await?;
            continue;
        };
        let mut last_error: Option<crate::providers::ProviderError> = None;
        let mut settled = false;
        for gateway in &routes {
            match dispatch_to_provider(pool, env_id, &channel, gateway, &message).await {
                Ok(receipt) => {
                    mark_delivery_sent(pool, env_id, delivery_id, &receipt).await?;
                    tracing::debug!(message_id = %inbox_id, channel = %channel, provider = %gateway.provider, "post: delivery retry succeeded");
                    settled = true;
                    break;
                }
                Err(err) => {
                    let retryable = crate::providers::is_retryable(&err);
                    last_error = Some(err);
                    if !retryable {
                        break;
                    }
                }
            }
        }
        if !settled {
            if let Some(err) = last_error {
                let permanent = !crate::providers::is_retryable(&err);
                let err = err.to_string();
                schedule_retry_or_dlq(pool, inbox_id, env_id, &channel, &err, permanent).await?;
            }
        }
        finalize_inbox(pool, inbox_id, env_id).await?;
    }
    Ok(count)
}

/// Render the delivery content (subject, body, format) for a message:
/// the template when `metadata.template_key` is present, else the inbox
/// row's literals. Reads run under the env's tenant context (FORCE RLS).
async fn render_delivery_content(
    pool: &sqlx::PgPool,
    inbox_id: uuid::Uuid,
    env_id: uuid::Uuid,
    metadata: &serde_json::Value,
) -> (String, String, String) {
    match render_template(pool, env_id, metadata).await {
        Ok(Some(rendered)) => (rendered.0, rendered.1, "text".to_string()),
        _ => {
            // FORCE RLS: the row is only visible under its env's context.
            let row = {
                let mut tx = match pool.begin().await {
                    Ok(t) => t,
                    Err(_) => return (String::new(), String::new(), "text".to_string()),
                };
                let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
                    .bind(env_id)
                    .execute(&mut *tx)
                    .await;
                let r = sqlx::query(
                    "SELECT subject, body, body_format FROM inbox WHERE id = $1 AND env_id = $2",
                )
                .bind(inbox_id)
                .bind(env_id)
                .fetch_one(&mut *tx)
                .await
                .ok();
                let _ = tx.commit().await;
                r
            };
            match row {
                Some(r) => (
                    r.get::<String, _>("subject"),
                    r.get::<String, _>("body"),
                    r.get::<String, _>("body_format"),
                ),
                None => (String::new(), String::new(), "text".to_string()),
            }
        }
    }
}

/// Read one mailbox-level field from the inbox row under the env's tenant
/// context (FORCE RLS silences a context-free read).
async fn inbox_field_uuid(
    pool: &sqlx::PgPool,
    inbox_id: uuid::Uuid,
    env_id: uuid::Uuid,
    field: &str,
) -> Option<uuid::Uuid> {
    let column = match field {
        "recipient_user_id" => "recipient_user_id",
        _ => return None,
    };
    let mut tx = pool.begin().await.ok()?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .ok()?;
    let value: Option<uuid::Uuid> = sqlx::query_scalar(&format!(
        "SELECT {column} FROM inbox WHERE id = $1 AND env_id = $2"
    ))
    .bind(inbox_id)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .ok()
    .flatten();
    let _ = tx.commit().await;
    value
}

/// Settle a delivery row whose channel no longer applies (recipient data
/// gone between passes): terminal without a gateway dispatch, so the
/// inbox row can finalize instead of hot-looping on a dead channel.
async fn settle_skipped_channel(
    pool: &sqlx::PgPool,
    inbox_id: uuid::Uuid,
    env_id: uuid::Uuid,
    channel: &str,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    sqlx::query(
        r#"UPDATE deliveries
              SET status = 'sent', next_retry_at = NULL
            WHERE inbox_id = $1 AND channel = $2 AND status = 'pending'"#,
    )
    .bind(inbox_id)
    .bind(channel)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{external_channels, retry_budget, retry_delay_secs};

    /// The design backoff curve: 1s, 5s, 30s, 2min, 10min; indices past
    /// the curve repeat the final step (post DESIGN §10).
    #[test]
    fn retry_delay_curve_matches_design() {
        assert_eq!(retry_delay_secs(0), 1);
        assert_eq!(retry_delay_secs(1), 5);
        assert_eq!(retry_delay_secs(2), 30);
        assert_eq!(retry_delay_secs(3), 120);
        assert_eq!(retry_delay_secs(4), 600);
        // Past the curve: clamp to the final 10-minute step.
        assert_eq!(retry_delay_secs(5), 600);
        assert_eq!(retry_delay_secs(50), 600);
    }

    /// Budget: the row's `max_retries` capped by the curve length - a row
    /// may only LOWER the curve budget (post DESIGN §10).
    #[test]
    fn retry_budget_caps_max_retries() {
        assert_eq!(retry_budget(3), 3);
        assert_eq!(retry_budget(5), 5);
        assert_eq!(retry_budget(10), 5); // curve length caps
        assert_eq!(retry_budget(0), 0);
        assert_eq!(retry_budget(-2), 0); // defensive: negative → no budget
    }

    /// External-channel dispatch matrix (mirrors tests/integration.rs).
    #[test]
    fn external_channels_matrix() {
        assert_eq!(
            external_channels("info", Some("u@e.com"), None),
            vec!["email"]
        );
        assert!(external_channels("info", Some(""), None).is_empty());
        assert!(external_channels("info", None, None).is_empty());
        assert_eq!(
            external_channels("info", None, Some("+15551234567")),
            vec!["sms"]
        );
        // Empty phone must not fire the sms channel.
        assert!(external_channels("info", None, Some("")).is_empty());
        assert_eq!(
            external_channels("security", None, None),
            vec!["push", "web_push"]
        );
        assert_eq!(external_channels("transaction", None, None), vec!["push"]);
        assert_eq!(external_channels("statement", None, None), vec!["mail"]);
        assert_eq!(external_channels("letter", None, None), vec!["mail"]);
        assert_eq!(
            external_channels("security", Some("a@b.c"), None),
            vec!["email", "push", "web_push"]
        );
        assert_eq!(
            external_channels("security", Some("a@b.c"), Some("+15551234567")),
            vec!["email", "sms", "push", "web_push"]
        );
    }
}
