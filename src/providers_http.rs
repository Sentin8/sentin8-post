// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Post
// SPDX-License-Identifier: Apache-2.0

//! The provider adapters behind the `ProviderKind` seam (post DESIGN.md §4
//! "Provider adapters").
//!
//! Each adapter is a small async function: resolve its credential, call the
//! provider's HTTP API, and map the answer onto [`ProviderError`]. The
//! transport classification (`classify_status`) is shared so the retry
//! taxonomy is identical everywhere.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::providers::{
    classify_status, http_client, OutboundMessage, ProviderError, ProviderReceipt,
};

/// Resolve a credential reference for a tenant env.
///
/// `config_key` is the reference field in the gateway's `config` JSON (for
/// example `auth_token_ref`). The value is a `secrets://...` reference.
/// Resolution is tenant-scoped: the workload posts
/// `x-sentin8-target-env-id` so an env's secret resolves inside that env
/// (secrets DESIGN §5). Missing or unresolvable references are a
/// [`ProviderError::Credential`] (retryable - the operator can fix it).
pub async fn resolve_ref(
    env_id: uuid::Uuid,
    config: &serde_json::Value,
    config_key: &str,
    workload: &str,
) -> Result<String, ProviderError> {
    let reference = config
        .get(config_key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ProviderError::Credential(format!("gateway config is missing {config_key}"))
        })?;
    let value = sentin8_secrets_sdk::secrets::resolve_credential_as_env(
        reference,
        workload,
        &sentin8_secrets_sdk::secrets::secrets_base_url(),
        env_id,
    )
    .await
    .map_err(|e| ProviderError::Credential(format!("{config_key} resolve: {e}")))?;
    value
        .into_string()
        .map_err(|e| ProviderError::Credential(format!("{config_key} decode: {e}")))
}

// ── Twilio ───────────────────────────────────────────────────────────────

/// Send one SMS through Twilio's Messages API.
///
/// Config: `account_sid` (identifier, non-secret), `from_number` (E.164),
/// `auth_token_ref` (secret reference). Recipient phone rides the inbox row.
pub async fn twilio_send(
    env_id: uuid::Uuid,
    config: &serde_json::Value,
    msg: &OutboundMessage,
) -> Result<ProviderReceipt, ProviderError> {
    let account_sid = config
        .get("account_sid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProviderError::Permanent("twilio gateway is missing account_sid".into()))?
        .to_string();
    let from_number = config
        .get("from_number")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProviderError::Permanent("twilio gateway is missing from_number".into()))?
        .to_string();
    let auth_token = resolve_ref(env_id, config, "auth_token_ref", "post-gateways").await?;
    let to = msg
        .recipient_phone
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| ProviderError::Permanent("sms: inbox row has no recipient_phone".into()))?;

    let client = http_client(20).map_err(ProviderError::Retryable)?;
    let url = format!("https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json");
    let resp = client
        .post(&url)
        .basic_auth(&account_sid, Some(&auth_token))
        .form(&[
            ("To", to.to_string()),
            ("From", from_number),
            ("Body", msg.body.clone()),
        ])
        .send()
        .await
        .map_err(|e| ProviderError::Retryable(format!("twilio transport: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if let Some(err) = classify_status(status, &text) {
        return Err(err);
    }
    let message_id = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("sid").and_then(|s| s.as_str()).map(str::to_string));
    Ok(ProviderReceipt {
        provider_message_id: message_id,
    })
}

// ── Amazon SNS ───────────────────────────────────────────────────────────

/// Send one SMS through Amazon SNS (`Publish` with `PhoneNumber`).
///
/// Config: `region` (identifier), `access_key_id` (identifier, non-secret),
/// `secret_key_ref` (secret reference), optional `session_token_ref`.
/// Requests are signed with AWS SigV4.
pub async fn sns_send(
    env_id: uuid::Uuid,
    config: &serde_json::Value,
    msg: &OutboundMessage,
) -> Result<ProviderReceipt, ProviderError> {
    let region = config
        .get("region")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProviderError::Permanent("sns gateway is missing region".into()))?
        .to_string();
    // `region` is tenant-supplied and becomes part of the SNS hostname: it must
    // be a plain AWS region label, never a host or path fragment.
    if !valid_sns_region(&region) {
        return Err(ProviderError::Permanent(format!(
            "sns gateway region {region:?} is not a valid AWS region"
        )));
    }
    let access_key_id = config
        .get("access_key_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProviderError::Permanent("sns gateway is missing access_key_id".into()))?
        .to_string();
    let secret_key = resolve_ref(env_id, config, "secret_key_ref", "post-gateways").await?;
    let session_token = match config.get("session_token_ref").and_then(|v| v.as_str()) {
        Some(_) => Some(resolve_ref(env_id, config, "session_token_ref", "post-gateways").await?),
        None => None,
    };
    let to = msg
        .recipient_phone
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| ProviderError::Permanent("sms: inbox row has no recipient_phone".into()))?;

    // The SNS Publish action is a form POST to the regional endpoint;
    // SigV4 signs the canonical request (service sns, host sns.{region}.
    // amazonaws.com, x-amz-date + x-amz-target absent - SNS uses the form
    // `Action=Publish` shape).
    let host = format!("sns.{region}.amazonaws.com");
    let endpoint = format!("https://{host}/");
    let mut params = [
        ("Action", "Publish".to_string()),
        ("Version", "2010-03-31".to_string()),
        ("Message", msg.body.clone()),
        ("PhoneNumber", to.to_string()),
    ];
    params.sort_by(|a, b| a.0.cmp(b.0));
    let body = params
        .iter()
        .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");
    let signed_headers = sigv4_sign(
        &access_key_id,
        &secret_key,
        session_token.as_deref(),
        &region,
        &host,
        &body,
    );
    let client = http_client(20).map_err(ProviderError::Retryable)?;
    let mut req = client.post(&endpoint).header(
        "content-type",
        "application/x-www-form-urlencoded; charset=utf-8",
    );
    for (name, value) in signed_headers {
        req = req.header(name, value);
    }
    let resp = req
        .body(body)
        .send()
        .await
        .map_err(|e| ProviderError::Retryable(format!("sns transport: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if let Some(err) = classify_status(status, &text) {
        return Err(err);
    }
    let message_id = text
        .split("<MessageId>")
        .nth(1)
        .and_then(|s| s.split("</MessageId>").next())
        .map(str::to_string);
    Ok(ProviderReceipt {
        provider_message_id: message_id,
    })
}

/// Percent-encode a string per AWS SigV4 rules (RFC 3986 unreserved set).
fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Sign a form-encoded SNS request with AWS Signature Version 4.
///
/// Returns the headers to attach. The signature covers the host, the
/// `x-amz-date` (and optional `x-amz-security-token`) headers, and the
/// SHA-256 of the body.
fn sigv4_sign(
    access_key_id: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    host: &str,
    body: &str,
) -> Vec<(&'static str, String)> {
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(body.as_bytes()));

    let mut canonical_headers = format!(
        "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:{host}\nx-amz-date:{amz_date}\n"
    );
    let mut signed_headers = "content-type;host;x-amz-date".to_string();
    let mut headers: Vec<(&'static str, String)> =
        vec![("host", host.to_string()), ("x-amz-date", amz_date.clone())];
    if let Some(token) = session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{token}\n"));
        signed_headers.push_str(";x-amz-security-token");
        headers.push(("x-amz-security-token", token.to_string()));
    }

    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{region}/sns/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let signing_key = signing_key(secret_key, &date_stamp, region, "sns");
    let signature = hex::encode(hmac_sha256(&signing_key, &string_to_sign));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    headers.push(("authorization", authorization));
    headers
}

fn hmac_sha256(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn signing_key(secret_key: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp);
    let k_region = hmac_sha256(&k_date, region);
    let k_service = hmac_sha256(&k_region, service);
    hmac_sha256(&k_service, "aws4_request")
}

// ── VoIP.ms (SMS / MMS) ──────────────────────────────────────────────────

/// VoIP.ms REST endpoint - one URL for every method (`method` is a form
/// field, post DESIGN.md §4.1 "VoIP.ms transport").
const VOIPMS_REST_URL: &str = "https://voip.ms/api/v1/rest.php";

/// Whether a tenant-supplied AWS region is a plain region label (`us-east-1`).
///
/// The region becomes part of the SNS hostname, so a dot, slash, colon, space
/// or upper-case character is refused (DESIGN.md §8 invariant 10).
fn valid_sns_region(region: &str) -> bool {
    !region.is_empty()
        && region.len() <= 32
        && region
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}
/// The single-SMS ceiling of `sendSMS`; above it the adapter uses
/// `sendMMS` (2048 characters, no media).
const VOIPMS_SMS_MAX_CHARS: usize = 160;
/// The `sendMMS` plain-text ceiling.
const VOIPMS_MMS_MAX_CHARS: usize = 2048;

/// The VoIP.ms operation for a body length: `sendSMS` up to 160 characters,
/// `sendMMS` (text only) above it. A body past 2048 characters is refused
/// before any request is spent on it.
///
/// Length is counted in Unicode scalar values (`chars().count()`), matching
/// the provider's character ceiling.
fn voipms_method_for(body: &str) -> Result<&'static str, ProviderError> {
    let len = body.chars().count();
    if len > VOIPMS_MMS_MAX_CHARS {
        return Err(ProviderError::Permanent(format!(
            "voip.ms: message is {len} characters (limit {VOIPMS_MMS_MAX_CHARS})"
        )));
    }
    Ok(if len <= VOIPMS_SMS_MAX_CHARS {
        "sendSMS"
    } else {
        "sendMMS"
    })
}

/// Map a VoIP.ms JSON `status` value onto the failure taxonomy (post
/// DESIGN.md §4.1 "VoIP.ms transport").
///
/// The REST API answers HTTP 200 for business failures, so the status code
/// in the body is the only signal: `success` is `None`, rate/throttle and
/// deferred-carrier outcomes are retryable, account/configuration problems
/// are credential errors the operator fixes, and anything else is permanent.
fn voipms_error(status: &str, detail: &str) -> Option<ProviderError> {
    match status {
        "success" => None,
        "api_limit_exceeded" | "method_maintenance" | "sms_wait_message" | "sms_failed"
        | "limit_reached" => Some(ProviderError::Retryable(format!(
            "voip.ms {status}: {detail}"
        ))),
        "invalid_credentials" | "ip_not_enabled" | "api_not_enabled" | "missing_credentials" => {
            Some(ProviderError::Credential(format!(
                "voip.ms {status}: {detail}"
            )))
        }
        other => Some(ProviderError::Permanent(format!(
            "voip.ms {other}: {detail}"
        ))),
    }
}

/// Parse one voip.ms response body into a receipt or a typed failure.
///
/// Pure (no I/O) so the status-code taxonomy is unit-tested directly: the
/// success body carries the message id in `sms` (`sendSMS`) or `mms`
/// (`sendMMS`).
fn voipms_response(body: &str) -> Result<ProviderReceipt, ProviderError> {
    let parsed: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| ProviderError::Retryable(format!("voip.ms response decode: {e}")))?;
    let status = parsed
        .get("status")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ProviderError::Retryable("voip.ms response has no status".into()))?;
    if let Some(err) = voipms_error(status, body) {
        return Err(err);
    }
    let message_id = ["sms", "mms"]
        .iter()
        .find_map(|k| parsed.get(*k))
        .and_then(|v| match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        });
    Ok(ProviderReceipt {
        provider_message_id: message_id,
    })
}

/// Send one SMS (or text-only MMS for a long body) through VoIP.ms.
///
/// Config: `api_username` (identifier, non-secret), `did` (the SMS-enabled
/// sender DID; `from_number` is accepted as an alias), `api_password_ref`
/// (secret reference). The credentials travel in the form body, never the
/// URL, and `content_type=json` selects the JSON response shape. The DID's
/// `dialmode` (NANPA / E164) is a `setSMS` setting configured in the portal
/// once, not a per-send parameter, so it is not sent here.
pub async fn voipms_send(
    env_id: uuid::Uuid,
    config: &serde_json::Value,
    msg: &OutboundMessage,
) -> Result<ProviderReceipt, ProviderError> {
    let api_username = config
        .get("api_username")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProviderError::Permanent("voip.ms gateway is missing api_username".into()))?
        .to_string();
    let did = config
        .get("did")
        .or_else(|| config.get("from_number"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProviderError::Permanent("voip.ms gateway is missing did".into()))?
        .to_string();
    let api_password = resolve_ref(env_id, config, "api_password_ref", "post-gateways").await?;
    let to = msg
        .recipient_phone
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| ProviderError::Permanent("sms: inbox row has no recipient_phone".into()))?;
    let method = voipms_method_for(&msg.body)?;

    let form: Vec<(&str, String)> = vec![
        ("api_username", api_username),
        ("api_password", api_password),
        ("content_type", "json".to_string()),
        ("method", method.to_string()),
        ("did", did),
        ("dst", to.to_string()),
        ("message", msg.body.clone()),
    ];

    let client = http_client(20).map_err(ProviderError::Retryable)?;
    let resp = client
        .post(VOIPMS_REST_URL)
        .form(&form)
        .send()
        .await
        .map_err(|e| ProviderError::Retryable(format!("voip.ms transport: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if let Some(err) = classify_status(status, &text) {
        return Err(err);
    }
    voipms_response(&text)
}

// ── Email8 transactional send ────────────────────────────────────────────

/// Send one email through Email8:Mta (`POST /v1/send`, email8-mta DESIGN
/// §4.1). The M2M `post-email8` workload certificate is the identity; the
/// tenant rides `x-sentin8-target-env-id`. No credential is stored.
pub async fn email8_send(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    config: &serde_json::Value,
    msg: &OutboundMessage,
) -> Result<ProviderReceipt, ProviderError> {
    let to = msg
        .recipient_email
        .as_deref()
        .filter(|e| !e.is_empty())
        .ok_or_else(|| {
            ProviderError::Permanent("email: inbox row has no recipient_email".into())
        })?;
    let cfg = sentin8::config::Sentin8Config::from_env();
    let base = match config
        .get("base_url")
        .and_then(|v| v.as_str())
        .filter(|u| !u.is_empty())
    {
        Some(u) => u.trim_end_matches('/').to_string(),
        None => {
            let domain = env_domain(pool, env_id).await;
            cfg.env_service_url(pool, "email8:mta", &domain).await
        }
    };
    let from = match config
        .get("from")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        Some(from) => from.to_string(),
        None => {
            // Deterministic env default sender: no-reply@<env domain>. The
            // operator sets an explicit `from` when the env's mail domain
            // differs (a gateway row may name any signable address).
            format!("no-reply@{}", env_domain(pool, env_id).await)
        }
    };

    // `base_url` is tenant-supplied (the fleet default derives from the
    // env domain): validate the target eagerly so a literal interior address
    // is refused before the connector (hardening §3.22.7 - the guarded
    // resolver is never consulted for a numeric host).
    let target = format!("{base}/v1/send");
    sentin8::middleware::outbound_fetch::validate_target(&target)
        .map_err(|e| ProviderError::Permanent(format!("email8 target refused: {e}")))?;

    let client = workload_mtls_client("post-email8")
        .await
        .map_err(ProviderError::Credential)?;
    let payload = serde_json::json!({
        "from": from,
        "from_name": config.get("from_name"),
        "to": [to],
        "subject": msg.subject,
        "text": if msg.body_format == "html" { serde_json::Value::Null } else { serde_json::json!(msg.body) },
        "html": if msg.body_format == "html" { serde_json::json!(msg.body) } else { serde_json::Value::Null },
        "category": config.get("category").and_then(|v| v.as_str()).unwrap_or("transaction"),
        "idempotency_key": msg.inbox_id.to_string(),
        "metadata": { "post_inbox_id": msg.inbox_id.to_string() },
    });
    let resp = client
        .post(format!("{base}/v1/send"))
        .header("x-sentin8-target-env-id", env_id.to_string())
        .json(&payload)
        .send()
        .await
        .map_err(|e| ProviderError::Retryable(format!("email8 transport: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if let Some(err) = classify_status(status, &text) {
        return Err(err);
    }
    let id = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| {
            v.get("queue_id")
                .and_then(|s| s.as_str())
                .map(str::to_string)
        });
    Ok(ProviderReceipt {
        provider_message_id: id,
    })
}

/// SMTP-over-HTTP relay (`config.gateway_url`): the generic adapter the
/// channel shipped with. Auth rides `secret_ref` when present.
pub async fn smtp_relay_send(
    env_id: uuid::Uuid,
    config: &serde_json::Value,
    msg: &OutboundMessage,
) -> Result<ProviderReceipt, ProviderError> {
    let to = msg
        .recipient_email
        .as_deref()
        .filter(|e| !e.is_empty())
        .ok_or_else(|| {
            ProviderError::Permanent("email: inbox row has no recipient_email".into())
        })?;
    let relay_url = config
        .get("gateway_url")
        .and_then(|v| v.as_str())
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            ProviderError::Permanent("smtp_relay gateway is missing gateway_url".into())
        })?;
    // `gateway_url` is tenant-supplied: validate the target before the client
    // is built, so a non-https or malformed URL is a permanent refusal.
    sentin8::middleware::outbound_fetch::validate_target(relay_url)
        .map_err(|e| ProviderError::Permanent(format!("smtp_relay gateway_url refused: {e}")))?;
    let credential = match config.get("secret_ref").and_then(|v| v.as_str()) {
        Some(_) => Some(resolve_ref(env_id, config, "secret_ref", "post-gateways").await?),
        None => None,
    };
    // Tenant-supplied URL - ride the egress guard (DESIGN.md §8 invariant 10).
    let client = guarded_provider_client(20).map_err(ProviderError::Retryable)?;
    let mut req = client.post(relay_url).json(&serde_json::json!({
        "to": to,
        "subject": msg.subject,
        "text": msg.body,
        "message_id": msg.inbox_id,
    }));
    if let Some(token) = credential {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ProviderError::Retryable(format!("smtp relay transport: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if let Some(err) = classify_status(status, &text) {
        return Err(err);
    }
    Ok(ProviderReceipt {
        provider_message_id: None,
    })
}

// ── Sentin8:SMS ──────────────────────────────────────────────────────────

/// Forward one SMS to Sentin8:SMS (`POST /v1/send`).
///
/// The `post-sms` workload certificate is the identity; SMS owns the modem
/// registry, encoding, and queue. The response is 202 enqueue-only, so the
/// inbox relay settles the delivery at once - the SMS worker's own retry
/// curve and events carry the rest. Failure typing comes from the HTTP
/// status (same taxonomy).
pub async fn sms_send(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    msg: &OutboundMessage,
) -> Result<ProviderReceipt, ProviderError> {
    let to = msg
        .recipient_phone
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| ProviderError::Permanent("sms: inbox row has no recipient_phone".into()))?;
    let cfg = sentin8::config::Sentin8Config::from_env();
    let base = cfg.platform_service_url(pool, "sentin8:sms").await;
    let client = workload_mtls_client("post-sms")
        .await
        .map_err(ProviderError::Credential)?;
    let resp = client
        .post(format!("{base}/v1/send"))
        .header("x-sentin8-target-env-id", env_id.to_string())
        .json(&serde_json::json!({
            "to": to,
            "body": msg.body,
            "idempotency_key": msg.inbox_id.to_string(),
        }))
        .send()
        .await
        .map_err(|e| ProviderError::Retryable(format!("sms transport: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if let Some(err) = classify_status(status, &text) {
        return Err(err);
    }
    let message_id = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("id").and_then(|s| s.as_str()).map(str::to_string));
    Ok(ProviderReceipt {
        provider_message_id: message_id,
    })
}

// ── Sentin8:Push ─────────────────────────────────────────────────────────

/// Forward one notification to Sentin8:Push (`POST /v1/deliver`).
///
/// The `post-push` workload certificate is the identity; push owns the
/// device registry and provider choice. Failure typing comes from the HTTP
/// status (same taxonomy).
pub async fn push_send(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
    msg: &OutboundMessage,
) -> Result<ProviderReceipt, ProviderError> {
    let recipient = msg.recipient_user_id.ok_or_else(|| {
        ProviderError::Permanent("push: inbox row has no recipient_user_id".into())
    })?;
    let cfg = sentin8::config::Sentin8Config::from_env();
    let base = cfg.platform_service_url(pool, "sentin8:push").await;
    let client = workload_mtls_client("post-push")
        .await
        .map_err(ProviderError::Credential)?;
    let resp = client
        .post(format!("{base}/v1/deliver"))
        .header("x-sentin8-target-env-id", env_id.to_string())
        .json(&serde_json::json!({
            "user_id": recipient.to_string(),
            "notification_id": msg.inbox_id.to_string(),
            "idempotency_key": msg.inbox_id.to_string(),
            "title": msg.subject,
            "body": msg.body,
            "deep_link": msg.deep_link,
        }))
        .send()
        .await
        .map_err(|e| ProviderError::Retryable(format!("push transport: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if let Some(err) = classify_status(status, &text) {
        return Err(err);
    }
    Ok(ProviderReceipt {
        provider_message_id: None,
    })
}

/// An egress-guarded client without a client identity, for a provider target
/// a tenant configures (`smtp_relay` `gateway_url`): https only, no
/// redirects, interior addresses refused unless the operator admits them.
///
/// The platform PQ crypto provider is installed once per process, the same
/// as [`http_client`](crate::providers::http_client) does.
fn guarded_provider_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = sentin8::tls::crypto::sentin8_pq_provider().install_default();
    });
    sentin8::middleware::outbound_fetch::apply_egress_guard(
        reqwest::Client::builder().timeout(std::time::Duration::from_secs(timeout_secs)),
    )
    .and_then(|b| {
        b.build()
            .map_err(|e| sentin8::middleware::outbound_fetch::EgressError::Transport(e.to_string()))
    })
    .map_err(|e| format!("egress-guarded client build: {e}"))
}

/// Build the mTLS client presenting a named workload certificate.
///
/// a delivery provider's `base_url` is tenant-configured, so this
/// client rides the egress guard (https only, no redirects, interior
/// addresses refused unless the operator admits them). The platform-plane
/// fallback (`{service}.ops.sys.{domain}`) is a fleet hostname and stays
/// reachable. The workload identity is unchanged.
async fn workload_mtls_client(workload: &str) -> Result<reqwest::Client, String> {
    let cfg = sentin8::config::Sentin8Config::from_env();
    let cert = sentin8::auth::m2m::ensure_workload_certificate(
        &cfg.sentin8_auth_issuer(),
        workload,
        &sentin8::auth::m2m::platform_ca_path(),
    )
    .await
    .map_err(|e| format!("{workload} workload certificate: {e}"))?;
    let mtls = sentin8::middleware::mtls::MtlsConfig::new(
        &cert.ca_cert_path,
        &cert.cert_path,
        &cert.key_path,
    );
    sentin8::middleware::mtls::build_mtls_client_egress_guarded(&mtls)
        .map_err(|e| format!("{workload} mTLS client: {e}"))
}

/// The env's domain (`{env_slug}.{org_domain}`), from `sys`.
async fn env_domain(pool: &sqlx::PgPool, env_id: uuid::Uuid) -> String {
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(_) => return String::new(),
    };
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let row: Option<(String, String)> = sqlx::query_as(
        r#"SELECT o.domain, e.slug
             FROM sys.environments e
             JOIN sys.organizations o ON o.id = e.org_id
            WHERE e.id = $1"#,
    )
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .ok()
    .flatten();
    let _ = tx.rollback().await;
    let cfg = sentin8::config::Sentin8Config::from_env();
    match row {
        Some((org_domain, env_slug)) => cfg.env_domain(&env_slug, &org_domain),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aws_uri_encode_matches_sigv4_rules() {
        assert_eq!(aws_uri_encode("a b", true), "a%20b");
        assert_eq!(aws_uri_encode("a/b", true), "a%2Fb");
        assert_eq!(aws_uri_encode("a/b", false), "a/b");
        assert_eq!(aws_uri_encode("A-Z_0.9~", true), "A-Z_0.9~");
        assert_eq!(aws_uri_encode("+15551234", true), "%2B15551234");
    }

    #[test]
    fn sigv4_headers_carry_authorization_and_date() {
        let headers = sigv4_sign(
            "AKID",
            "SECRET",
            None,
            "us-east-1",
            "sns.us-east-1.amazonaws.com",
            "Action=Publish",
        );
        let names: Vec<&str> = headers.iter().map(|(n, _)| *n).collect();
        assert!(names.contains(&"authorization"));
        assert!(names.contains(&"x-amz-date"));
        assert!(names.contains(&"host"));
        let auth = headers
            .iter()
            .find(|(n, _)| *n == "authorization")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKID/"));
        assert!(auth.contains("/us-east-1/sns/aws4_request"));
        assert!(auth.contains("SignedHeaders=content-type;host;x-amz-date"));
    }

    #[test]
    fn voipms_method_follows_the_character_ceiling() {
        assert_eq!(voipms_method_for("hi").unwrap(), "sendSMS");
        let at_limit = "a".repeat(160);
        assert_eq!(voipms_method_for(&at_limit).unwrap(), "sendSMS");
        let over = "a".repeat(161);
        assert_eq!(voipms_method_for(&over).unwrap(), "sendMMS");
        // Length is counted in characters, not bytes: a multi-byte body of
        // 160 characters still fits one SMS.
        let multibyte = "\u{e9}".repeat(160);
        assert_eq!(multibyte.len(), 320);
        assert_eq!(voipms_method_for(&multibyte).unwrap(), "sendSMS");
        let too_long = "a".repeat(2049);
        assert!(matches!(
            voipms_method_for(&too_long),
            Err(ProviderError::Permanent(_))
        ));
    }

    #[test]
    fn voipms_status_maps_onto_the_failure_taxonomy() {
        assert!(voipms_error("success", "").is_none());
        for code in [
            "api_limit_exceeded",
            "method_maintenance",
            "sms_wait_message",
            "sms_failed",
            "limit_reached",
        ] {
            assert!(
                matches!(voipms_error(code, ""), Some(ProviderError::Retryable(_))),
                "{code} must be retryable"
            );
        }
        for code in [
            "invalid_credentials",
            "ip_not_enabled",
            "api_not_enabled",
            "missing_credentials",
        ] {
            assert!(
                matches!(voipms_error(code, ""), Some(ProviderError::Credential(_))),
                "{code} must be a credential error"
            );
        }
        for code in [
            "invalid_did",
            "missing_did",
            "invalid_dst",
            "invalid_contact",
            "invalid_from_number",
            "invalid_to_number",
            "message_empty",
            "sms_toolong",
            "sms_apply_regulations",
            "missing_method",
            "invalid_method",
        ] {
            assert!(
                matches!(voipms_error(code, ""), Some(ProviderError::Permanent(_))),
                "{code} must be permanent"
            );
        }
        // An unknown code defaults to permanent - the provider said no.
        assert!(matches!(
            voipms_error("something_new", ""),
            Some(ProviderError::Permanent(_))
        ));
    }

    #[test]
    fn voipms_response_reads_the_message_id_from_sms_or_mms() {
        let sms = voipms_response(r#"{"status":"success","sms":"23434"}"#).unwrap();
        assert_eq!(sms.provider_message_id.as_deref(), Some("23434"));
        // The live API returns the id as a JSON string; a numeric id (as
        // some wrappers document) parses to the same receipt.
        let numeric = voipms_response(r#"{"status":"success","sms":23434}"#).unwrap();
        assert_eq!(numeric.provider_message_id.as_deref(), Some("23434"));
        let mms = voipms_response(r#"{"status":"success","mms":"77"}"#).unwrap();
        assert_eq!(mms.provider_message_id.as_deref(), Some("77"));
        let denied = voipms_response(r#"{"status":"invalid_dst"}"#).unwrap_err();
        assert!(matches!(denied, ProviderError::Permanent(_)));
        let throttled = voipms_response(r#"{"status":"api_limit_exceeded"}"#).unwrap_err();
        assert!(matches!(throttled, ProviderError::Retryable(_)));
        // A non-JSON body (an upstream HTML error page) is retryable.
        assert!(matches!(
            voipms_response("<html>oops</html>"),
            Err(ProviderError::Retryable(_))
        ));
        assert!(matches!(
            voipms_response(r#"{"no_status":"x"}"#),
            Err(ProviderError::Retryable(_))
        ));
    }

    #[test]
    fn sigv4_session_token_is_signed_when_present() {
        let headers = sigv4_sign(
            "AKID",
            "SECRET",
            Some("TOKEN"),
            "us-east-1",
            "sns.us-east-1.amazonaws.com",
            "Action=Publish",
        );
        assert!(headers
            .iter()
            .any(|(n, v)| *n == "x-amz-security-token" && v == "TOKEN"));
        let auth = headers
            .iter()
            .find(|(n, _)| *n == "authorization")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(auth.contains("x-amz-security-token"));
    }

    /// A tenant-supplied SNS region forms a hostname, so it must be a plain
    /// region label - anything that could carry a host or path is refused.
    #[test]
    fn sns_region_rejects_host_or_path_injection() {
        for region in ["us-east-1", "eu-west-2", "ap-southeast-1"] {
            assert!(valid_sns_region(region), "{region} must be accepted");
        }
        for region in [
            "us-east-1.evil.example",
            "us-east-1/ev",
            "us-east-1:8080",
            "US-EAST-1",
            "us east 1",
            "",
            &"a".repeat(33),
        ] {
            assert!(!valid_sns_region(region), "{region:?} must be rejected");
        }
    }

    /// `gateway_url` is tenant-supplied: a non-https or hostless target is
    /// refused before the guarded client is built.
    #[test]
    fn smtp_relay_gateway_url_is_validated_before_the_client() {
        assert!(
            sentin8::middleware::outbound_fetch::validate_target("https://relay.example/send")
                .is_ok()
        );
        for url in ["http://relay.example/send", "https://", "not a url"] {
            assert!(
                sentin8::middleware::outbound_fetch::validate_target(url).is_err(),
                "{url:?} must be refused"
            );
        }
    }
}
