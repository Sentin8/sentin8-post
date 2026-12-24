// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Post
// SPDX-License-Identifier: Apache-2.0

//! # post-contracts
//!
//! Wire types for the Sentin8:Post HTTP API (`DESIGN.md` §4). The service
//! handlers and the client both use these definitions, so the served DTOs and
//! the caller's payload cannot drift.
//!
//! This crate carries no I/O - serde + utoipa only.

#![deny(missing_docs)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Granular scope a caller needs to read messages and the DLQ.
pub const SCOPE_READ: &str = "sentin8:post:read";
/// Granular scope a caller needs to send a message and replay the DLQ.
pub const SCOPE_WRITE: &str = "sentin8:post:write";

/// `POST /v1/send` request body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SendMessageRequest {
    /// Message type identifier (`{producer}:{resource}:{event}` convention).
    pub message_type: String,
    /// Delivery category: `transaction` | `security` | `marketing` | `system`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Priority: `low` | `normal` | `high`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    /// Recipient user (drives the View channel and the push payload).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_user_id: Option<Uuid>,
    /// Recipient email address (drives the email channel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_email: Option<String>,
    /// Recipient phone number, E.164 (drives the sms channel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_phone: Option<String>,
    /// Recipient device token (drives the push channel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_device_token: Option<String>,
    /// Subject line.
    pub subject: String,
    /// Message body.
    pub body: String,
    /// Body format: `text` | `html` | `markdown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_format: Option<String>,
    /// Target tenant, for a cross-tenant platform pusher only.
    ///
    /// Ignored unless the caller is a certificate-authenticated platform
    /// workload with `sentin8:post:write`; a bearer caller always writes to
    /// its own env. When absent, the caller's env is used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_id: Option<Uuid>,
    /// Producer metadata (template key, deep link, decision data).
    #[serde(default = "default_metadata")]
    pub metadata: serde_json::Value,
}

fn default_metadata() -> serde_json::Value {
    serde_json::json!({})
}

impl SendMessageRequest {
    /// Build a request for one message.
    pub fn new(
        message_type: impl Into<String>,
        subject: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            message_type: message_type.into(),
            category: None,
            priority: None,
            recipient_user_id: None,
            recipient_email: None,
            recipient_phone: None,
            recipient_device_token: None,
            subject: subject.into(),
            body: body.into(),
            body_format: None,
            env_id: None,
            metadata: default_metadata(),
        }
    }

    /// Set the delivery category.
    pub fn with_category(mut self, category: impl Into<String>) -> Self {
        self.category = Some(category.into());
        self
    }

    /// Set the priority.
    pub fn with_priority(mut self, priority: impl Into<String>) -> Self {
        self.priority = Some(priority.into());
        self
    }

    /// Set the recipient user.
    pub fn with_recipient_user(mut self, user_id: Uuid) -> Self {
        self.recipient_user_id = Some(user_id);
        self
    }

    /// Set the recipient email address.
    pub fn with_recipient_email(mut self, email: impl Into<String>) -> Self {
        self.recipient_email = Some(email.into());
        self
    }

    /// Set the recipient phone number (E.164).
    pub fn with_recipient_phone(mut self, phone: impl Into<String>) -> Self {
        self.recipient_phone = Some(phone.into());
        self
    }

    /// Set the recipient device token.
    pub fn with_recipient_device_token(mut self, token: impl Into<String>) -> Self {
        self.recipient_device_token = Some(token.into());
        self
    }

    /// Set the producer metadata.
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }
}

/// `POST /v1/send` response body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SendMessageResponse {
    /// The queued inbox row id.
    pub id: Uuid,
    /// The tenant the row was written to.
    pub env_id: Uuid,
    /// Queue status (`queued`).
    pub status: String,
}

/// `GET /v1/messages` query parameters.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ListMessagesQuery {
    /// Filter by message type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_type: Option<String>,
    /// Filter by status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Maximum rows to return (server caps at 500).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    /// Only the caller's own messages (`recipient_user_id` match).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mine: Option<bool>,
    /// Only unread messages (`read_at IS NULL`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread: Option<bool>,
}

/// One message row as `GET /v1/messages` returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MessageSummary {
    /// Message id.
    pub id: Uuid,
    /// Producer identity the row belongs to.
    pub stream_family: String,
    /// Message type.
    pub message_type: String,
    /// Category.
    pub category: String,
    /// Priority.
    pub priority: String,
    /// Recipient user, when addressed to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_user_id: Option<Uuid>,
    /// Recipient email address, when addressed to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_email: Option<String>,
    /// Subject line.
    pub subject: String,
    /// Whether the row has been delivered.
    pub delivered: bool,
    /// Delivery time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
    /// Whether the recipient has read the message.
    pub read: bool,
    /// Read time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<DateTime<Utc>>,
    /// Producer metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

/// One delivery attempt for a message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeliveryAttempt {
    /// Delivery row id.
    pub id: Uuid,
    /// Channel: `view` | `email` | `sms` | `push` | `web_push` | `mail`.
    pub channel: String,
    /// Status: `pending` | `sent` | `delivered` | `failed` | `dlq`.
    pub status: String,
    /// The provider's own message id, when it answered one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_message_id: Option<String>,
    /// Attempts made so far.
    pub retry_count: i32,
    /// Last error, when the attempt failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Delivery time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

/// `GET /v1/messages/{id}` response body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MessageDetail {
    /// Message id.
    pub id: Uuid,
    /// Producer identity the row belongs to.
    pub stream_family: String,
    /// Message type.
    pub message_type: String,
    /// Category.
    pub category: String,
    /// Priority.
    pub priority: String,
    /// Recipient user, when addressed to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_user_id: Option<Uuid>,
    /// Recipient email address, when addressed to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_email: Option<String>,
    /// Recipient phone number, when addressed to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_phone: Option<String>,
    /// Recipient device token, when addressed to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_device_token: Option<String>,
    /// Subject line.
    pub subject: String,
    /// Message body.
    pub body: String,
    /// Body format.
    pub body_format: String,
    /// Producer metadata.
    pub metadata: serde_json::Value,
    /// Whether the row has been delivered.
    pub delivered: bool,
    /// Delivery time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
    /// Whether the recipient has read the message.
    pub read: bool,
    /// Read time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<DateTime<Utc>>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Every delivery attempt for this message.
    #[serde(default)]
    pub deliveries: Vec<DeliveryAttempt>,
}

/// `GET /v1/messages/{id}/content` response body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MessageContent {
    /// Subject line.
    pub subject: String,
    /// Message body.
    pub body: String,
    /// Body format.
    pub body_format: String,
}

/// `POST /v1/messages/{id}/read` response body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MarkReadResponse {
    /// Message id.
    pub id: Uuid,
    /// Always `true` (mark-read is idempotent).
    pub read: bool,
}

/// One dead-lettered delivery as `GET /v1/dlq` returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DlqEntry {
    /// DLQ row id.
    pub id: Uuid,
    /// The inbox row the delivery belongs to.
    pub inbox_id: Uuid,
    /// The delivery channel.
    pub channel: String,
    /// Last error.
    pub error: String,
    /// Retries spent before the row landed in the DLQ.
    pub retry_count: i32,
    /// Subject of the message.
    pub subject: String,
    /// Message type of the message.
    pub message_type: String,
    /// Producer identity of the message.
    pub stream_family: String,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_request_builder_sets_recipients_and_omits_none() {
        let req = SendMessageRequest::new("sys:auth:invitation", "Hello", "Body")
            .with_category("transaction")
            .with_recipient_phone("+15551234567");
        assert_eq!(req.message_type, "sys:auth:invitation");
        assert_eq!(req.recipient_phone.as_deref(), Some("+15551234567"));
        let json = serde_json::to_value(&req).expect("serialize");
        assert_eq!(json["category"], "transaction");
        assert_eq!(json["recipient_phone"], "+15551234567");
        assert!(json.get("recipient_email").is_none());
        assert!(json.get("recipient_user_id").is_none());
    }

    #[test]
    fn send_request_roundtrips_every_recipient_column() {
        let req = SendMessageRequest::new("t", "s", "b")
            .with_recipient_user(Uuid::nil())
            .with_recipient_email("a@b.c")
            .with_recipient_phone("+1")
            .with_recipient_device_token("tok");
        let back: SendMessageRequest =
            serde_json::from_value(serde_json::to_value(&req).unwrap()).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn message_summary_deserializes_the_served_shape() {
        let json = serde_json::json!({
            "id": Uuid::nil(),
            "stream_family": "sentin8:auth",
            "message_type": "auth:ciba:approval",
            "category": "security",
            "priority": "high",
            "subject": "Approve",
            "delivered": true,
            "read": false,
            "created_at": "2026-01-01T00:00:00Z"
        });
        let msg: MessageSummary = serde_json::from_value(json).expect("decode");
        assert_eq!(msg.category, "security");
        assert!(msg.metadata.is_none());
    }

    #[test]
    fn message_detail_deserializes_with_deliveries() {
        let json = serde_json::json!({
            "id": Uuid::nil(),
            "stream_family": "sentin8:auth",
            "message_type": "auth:ciba:approval",
            "category": "security",
            "priority": "high",
            "recipient_email": "a@b.c",
            "recipient_phone": "+15551234567",
            "subject": "Approve",
            "body": "Body",
            "body_format": "text",
            "metadata": {},
            "delivered": true,
            "read": false,
            "created_at": "2026-01-01T00:00:00Z",
            "deliveries": [{
                "id": Uuid::nil(),
                "channel": "email",
                "status": "sent",
                "retry_count": 1,
                "created_at": "2026-01-01T00:00:01Z"
            }]
        });
        let d: MessageDetail = serde_json::from_value(json).expect("decode");
        assert_eq!(d.deliveries.len(), 1);
        assert_eq!(d.deliveries[0].channel, "email");
        assert_eq!(d.recipient_phone.as_deref(), Some("+15551234567"));
    }

    #[test]
    fn list_query_omits_unset_filters() {
        let q = ListMessagesQuery {
            unread: Some(true),
            limit: Some(10),
            ..Default::default()
        };
        let json = serde_json::to_value(&q).expect("serialize");
        assert_eq!(json["unread"], true);
        assert!(json.get("mine").is_none());
        assert!(json.get("message_type").is_none());
    }

    #[test]
    fn scope_constants_match_the_service_mirror() {
        assert_eq!(SCOPE_READ, "sentin8:post:read");
        assert_eq!(SCOPE_WRITE, "sentin8:post:write");
    }
}
