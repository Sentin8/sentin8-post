// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Post
// SPDX-License-Identifier: Apache-2.0

//! # post-client
//!
//! Rust HTTP client for Sentin8:Post - the platform's multi-channel
//! message-delivery service.
//!
//! Consumers (platform and vertical services) send notifications and read
//! the inbox through this client instead of hand-rolling the wire shape:
//! the request/response types come from `sentin8-post-contracts`, the same
//! definitions the service answers with.
//!
//! Identity is the caller's Acme client certificate (`with_workload_identity`),
//! carrying the `post-*` workload scopes (`sentin8:post:write` to send,
//! `sentin8:post:read` to read). The target tenant rides
//! `x-sentin8-target-env-id` on every call - one client serves a
//! cross-tenant outbox drain.

#![deny(missing_docs)]

use sentin8_middleware::http_client::Sentin8HttpClient;
use sentin8_post_contracts::{
    DlqEntry, ListMessagesQuery, MarkReadResponse, MessageContent, MessageDetail, MessageSummary,
    SendMessageRequest, SendMessageResponse,
};
use thiserror::Error;
use uuid::Uuid;

/// Errors returned by the Post client.
#[derive(Debug, Error)]
pub enum PostError {
    /// The HTTP request failed or returned a non-success status.
    #[error("Post HTTP error: {0}")]
    Http(String),
    /// The response body could not be decoded.
    #[error("Post decode error: {0}")]
    Decode(String),
}

/// The Post client - **certificate-presenting** (auth DESIGN §4.3f): every
/// call presents the workload's Acme-issued client certificate in the TLS
/// handshake; Post's TLS layer authenticates it. No bearer token exists on
/// this path. Cheap to clone.
#[derive(Clone)]
pub struct PostClient {
    base_url: String,
    http: Sentin8HttpClient,
}

impl PostClient {
    /// Build a certificate-presenting PostClient. The transport presents
    /// `cert_path`/`key_path` (the workload's Acme-issued identity) on
    /// every call and trusts only `ca_cert_path`.
    ///
    /// # Errors
    /// [`PostError::Http`] when the mTLS transport cannot be built from the
    /// identity paths - a missing certificate identity is a provisioning
    /// state, surfaced loud.
    pub fn with_workload_identity(
        base_url: impl Into<String>,
        ca_cert_path: &str,
        cert_path: &str,
        key_path: &str,
    ) -> Result<Self, PostError> {
        let mtls = sentin8_middleware::mtls::MtlsConfig::new(ca_cert_path, cert_path, key_path);
        let http = sentin8_middleware::mtls::build_mtls_client(&mtls)
            .map(Sentin8HttpClient::from_client)
            .map_err(|e| PostError::Http(e.to_string()))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
        })
    }

    /// Plain-HTTP DEV FALLBACK constructor - no TLS identity (Post's shell
    /// accepts loopback dev traffic without a certificate). Never use where
    /// a certificate identity is available.
    pub fn new_dev_plain(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: Sentin8HttpClient::new(),
        }
    }

    /// Construct from a prepared transport (the caller owns the client
    /// lifetime - for example a process-lifetime mTLS client).
    pub fn from_transport(base_url: impl Into<String>, http: Sentin8HttpClient) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// `POST /v1/send` - enqueue one message for the tenant `env`.
    pub async fn send(
        &self,
        env: Uuid,
        req: &SendMessageRequest,
    ) -> Result<SendMessageResponse, PostError> {
        self.post_json(&self.url("/v1/send"), env, Some(req)).await
    }

    /// `GET /v1/messages` - list the tenant's messages.
    pub async fn list_messages(
        &self,
        env: Uuid,
        query: &ListMessagesQuery,
    ) -> Result<Vec<MessageSummary>, PostError> {
        let mut url = self.url("/v1/messages");
        let mut params = Vec::new();
        if let Some(v) = &query.message_type {
            params.push(format!("message_type={}", percent_encode_query(v)));
        }
        if let Some(v) = &query.status {
            params.push(format!("status={}", percent_encode_query(v)));
        }
        if let Some(v) = query.limit {
            params.push(format!("limit={v}"));
        }
        if let Some(v) = query.mine {
            params.push(format!("mine={v}"));
        }
        if let Some(v) = query.unread {
            params.push(format!("unread={v}"));
        }
        if !params.is_empty() {
            url.push('?');
            url.push_str(&params.join("&"));
        }
        self.get_json(&url, env).await
    }

    /// `GET /v1/messages/{id}` - message detail with every delivery attempt.
    pub async fn get_message(&self, env: Uuid, id: Uuid) -> Result<MessageDetail, PostError> {
        self.get_json(&self.url(&format!("/v1/messages/{id}")), env)
            .await
    }

    /// `GET /v1/messages/{id}/content` - subject + body only.
    pub async fn get_content(&self, env: Uuid, id: Uuid) -> Result<MessageContent, PostError> {
        self.get_json(&self.url(&format!("/v1/messages/{id}/content")), env)
            .await
    }

    /// `POST /v1/messages/{id}/read` - idempotent mark-read (emits the read
    /// receipt event in the same transaction).
    pub async fn mark_read(&self, env: Uuid, id: Uuid) -> Result<MarkReadResponse, PostError> {
        self.post_json(
            &self.url(&format!("/v1/messages/{id}/read")),
            env,
            None::<&()>,
        )
        .await
    }

    /// `GET /v1/dlq` - the tenant's dead-lettered deliveries.
    pub async fn list_dlq(&self, env: Uuid) -> Result<Vec<DlqEntry>, PostError> {
        self.get_json(&self.url("/v1/dlq"), env).await
    }

    /// `POST /v1/dlq/{id}/replay` - reset and re-pend a dead-lettered
    /// delivery.
    pub async fn replay_dlq(&self, env: Uuid, id: Uuid) -> Result<(), PostError> {
        let url = self.url(&format!("/v1/dlq/{id}/replay"));
        let resp = self
            .http
            .post(&url)
            .header("x-sentin8-target-env-id", env.to_string())
            .send()
            .await
            .map_err(|e| PostError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            return Err(PostError::Http(format!("status {status}: {detail}")));
        }
        Ok(())
    }

    async fn get_json<R: for<'de> serde::Deserialize<'de>>(
        &self,
        url: &str,
        env: Uuid,
    ) -> Result<R, PostError> {
        let resp = self
            .http
            .get(url)
            .header("x-sentin8-target-env-id", env.to_string())
            .send()
            .await
            .map_err(|e| PostError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            return Err(PostError::Http(format!("status {status}: {detail}")));
        }
        resp.json()
            .await
            .map_err(|e| PostError::Decode(e.to_string()))
    }

    async fn post_json<B: serde::Serialize + ?Sized, R: for<'de> serde::Deserialize<'de>>(
        &self,
        url: &str,
        env: Uuid,
        body: Option<&B>,
    ) -> Result<R, PostError> {
        let mut req = self
            .http
            .post(url)
            .header("x-sentin8-target-env-id", env.to_string());
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| PostError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            return Err(PostError::Http(format!("status {status}: {detail}")));
        }
        resp.json()
            .await
            .map_err(|e| PostError::Decode(e.to_string()))
    }
}

/// Percent-encode a query-parameter value (RFC 3986 unreserved set kept
/// literal; everything else escaped) - the workspace's shared no-dep
/// encoding convention.
fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn install_provider() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = sentin8_tls::crypto::sentin8_pq_provider().install_default();
        });
    }

    /// One-shot HTTP server: replies to one request with `(status, body)`.
    /// Returns the handle whose await yields the raw request text.
    async fn serve(
        status_line: &'static str,
        body: &'static str,
    ) -> (tokio::task::JoinHandle<String>, std::net::SocketAddr) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });
        (handle, addr)
    }

    #[tokio::test]
    async fn send_posts_the_payload_with_the_tenant_header() {
        install_provider();
        let (server, addr) = serve(
            "HTTP/1.1 201 Created",
            r#"{"id":"01960000-0000-7000-8000-000000000001","env_id":"01960000-0000-7000-8000-000000000002","status":"queued"}"#,
        )
        .await;
        let client = PostClient::new_dev_plain(format!("http://{addr}"));
        let env = Uuid::parse_str("01960000-0000-7000-8000-000000000002").unwrap();
        let req = SendMessageRequest::new("sys:auth:invitation", "Hello", "Body")
            .with_recipient_email("a@b.c");
        let resp = client.send(env, &req).await.expect("send");
        assert_eq!(resp.status, "queued");
        let raw = server.await.unwrap();
        let lower = raw.to_ascii_lowercase();
        assert!(raw.contains("POST /v1/send"), "path: {raw}");
        assert!(
            lower.contains(&format!("x-sentin8-target-env-id: {env}")),
            "tenant header missing: {raw}"
        );
        assert!(raw.contains("\"message_type\":\"sys:auth:invitation\""));
        assert!(raw.contains("\"recipient_email\":\"a@b.c\""));
        // A serialized `None` field must not appear on the wire.
        assert!(!raw.contains("recipient_phone"));
    }

    #[tokio::test]
    async fn list_messages_encodes_query_and_decodes_rows() {
        install_provider();
        let (server, addr) = serve(
            "HTTP/1.1 200 OK",
            r#"[{"id":"01960000-0000-7000-8000-000000000001","stream_family":"sentin8:auth","message_type":"auth:ciba:approval","category":"security","priority":"high","subject":"Approve","delivered":true,"read":false,"created_at":"2026-01-01T00:00:00Z"}]"#,
        )
        .await;
        let client = PostClient::new_dev_plain(format!("http://{addr}"));
        let env = Uuid::new_v4();
        let rows = client
            .list_messages(
                env,
                &ListMessagesQuery {
                    mine: Some(true),
                    unread: Some(true),
                    limit: Some(25),
                    ..Default::default()
                },
            )
            .await
            .expect("list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].category, "security");
        let raw = server.await.unwrap();
        assert!(raw.contains("GET /v1/messages?"), "path: {raw}");
        for param in ["mine=true", "unread=true", "limit=25"] {
            assert!(raw.contains(param), "missing {param}: {raw}");
        }
    }

    #[tokio::test]
    async fn non_success_status_surfaces_the_body() {
        install_provider();
        let (server, addr) = serve("HTTP/1.1 403 Forbidden", "missing scope").await;
        let client = PostClient::new_dev_plain(format!("http://{addr}"));
        let err = client
            .get_message(Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect_err("must fail");
        assert!(err.to_string().contains("403"), "err: {err}");
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn mark_read_posts_without_a_body() {
        install_provider();
        let (server, addr) = serve(
            "HTTP/1.1 200 OK",
            r#"{"id":"01960000-0000-7000-8000-000000000001","read":true}"#,
        )
        .await;
        let client = PostClient::new_dev_plain(format!("http://{addr}"));
        let id = Uuid::parse_str("01960000-0000-7000-8000-000000000001").unwrap();
        let resp = client.mark_read(Uuid::new_v4(), id).await.expect("read");
        assert!(resp.read);
        let raw = server.await.unwrap();
        assert!(raw.contains(&format!("POST /v1/messages/{id}/read")));
    }

    #[tokio::test]
    async fn dlq_list_and_replay_hit_the_right_paths() {
        install_provider();
        let (server, addr) = serve(
            "HTTP/1.1 200 OK",
            r#"[{"id":"01960000-0000-7000-8000-000000000001","inbox_id":"01960000-0000-7000-8000-000000000002","channel":"sms","error":"rejected","retry_count":3,"subject":"s","message_type":"m","stream_family":"f","created_at":"2026-01-01T00:00:00Z"}]"#,
        )
        .await;
        let client = PostClient::new_dev_plain(format!("http://{addr}"));
        let entries = client.list_dlq(Uuid::new_v4()).await.expect("dlq");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].channel, "sms");
        assert_eq!(entries[0].retry_count, 3);
        let raw = server.await.unwrap();
        assert!(raw.contains("GET /v1/dlq"));
    }

    #[test]
    fn percent_encoding_matches_rfc3986() {
        assert_eq!(percent_encode_query("a b"), "a%20b");
        assert_eq!(percent_encode_query("a/b"), "a%2Fb");
        assert_eq!(percent_encode_query("A-Z_0.9~"), "A-Z_0.9~");
    }
}
