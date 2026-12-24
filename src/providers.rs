// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Post
// SPDX-License-Identifier: Apache-2.0

//! Delivery provider adapters (post DESIGN.md §4 "Provider adapters").
//!
//! A gateway row (`post.gateways`) names, per environment and per channel,
//! which provider delivers the message and with which non-secret config.
//! This module turns that row into a real HTTP call:
//!
//! | channel | provider | transport | credential |
//! |---|---|---|---|
//! | `email` | `email8` | `POST {email8}/v1/send` (M2M workload cert) | workload cert, no secret |
//! | `email` | `smtp_relay` | `POST {config.gateway_url}` | `secret_ref` |
//! | `sms` | `twilio` | `POST .../Messages.json` (Basic auth) | `auth_token_ref` |
//! | `sms` | `sns` | AWS SigV4 `Publish` | `secret_key_ref` |
//! | `sms` | `voip.ms` | `POST voip.ms/api/v1/rest.php` (form) | `api_password_ref` |
//! | `push`, `web_push` | `sentin8:push` | `POST {push}/v1/deliver` (M2M workload cert) | workload cert, no secret |
//!
//! # Failure typing
//!
//! The distinction between retryable and permanent is load-bearing for the
//! relay's retry budget: a 429 or a 5xx is transient (retry on the curve), a
//! 4xx on a request the provider will not change its mind about - a bad
//! number, a rejected sender - is permanent and goes to the dead-letter
//! queue without burning the retry budget. Credential errors are retryable:
//! a secrets outage is not the recipient's fault.
//!
//! # Credentials
//!
//! Provider credentials are REFERENCES (`*_ref` keys in the gateway config),
//! resolved at dispatch time through Sentin8:Secrets, tenant-scoped (post
//! DESIGN §5). Plaintext never touches the database, never appears in a
//! response, and is zeroized on drop by the shared secrets crate.

use std::time::Duration;

/// Why a provider send failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// The provider could not be reached or answered 5xx/429: retry on the
    /// backoff curve.
    Retryable(String),
    /// The provider rejected the request permanently (bad number, refused
    /// sender, malformed payload): land in the DLQ without retrying.
    Permanent(String),
    /// The credential could not be resolved (secrets outage, missing
    /// secret reference): retryable - the operator can fix the credential.
    Credential(String),
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retryable(m) => write!(f, "retryable: {m}"),
            Self::Permanent(m) => write!(f, "permanent: {m}"),
            Self::Credential(m) => write!(f, "credential: {m}"),
        }
    }
}

impl std::error::Error for ProviderError {}

/// Map an HTTP status a provider answered onto the failure taxonomy.
///
/// Shared across every adapter because every provider follows the same
/// convention: 429 is a rate limit (retry, never permanent - a burst of
/// notifications must not mark a healthy recipient dead), 4xx is a request
/// the provider will keep rejecting, 5xx is the provider's problem.
pub fn classify_status(status: u16, body: &str) -> Option<ProviderError> {
    match status {
        200..=299 => None,
        429 => Some(ProviderError::Retryable(format!("rate limited: {body}"))),
        400..=499 => Some(ProviderError::Permanent(format!("rejected: {body}"))),
        _ => Some(ProviderError::Retryable(format!("provider error: {body}"))),
    }
}

/// What to deliver through a provider.
#[derive(Debug, Clone)]
pub struct OutboundMessage {
    /// Post's inbox row id (idempotency + correlation).
    pub inbox_id: uuid::Uuid,
    /// Rendering subject (email) or empty.
    pub subject: String,
    /// Rendered body.
    pub body: String,
    /// `text` | `html` | `markdown`.
    pub body_format: String,
    /// Recipient email address, if any.
    pub recipient_email: Option<String>,
    /// Recipient phone number (E.164), if any.
    pub recipient_phone: Option<String>,
    /// Recipient user id (for the push channel).
    pub recipient_user_id: Option<uuid::Uuid>,
    /// Deep-link reference for push payloads.
    pub deep_link: Option<String>,
}

/// A provider receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderReceipt {
    /// The provider's own message id, for support and delivery reports.
    pub provider_message_id: Option<String>,
}

/// Which provider a gateway row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    /// Transactional email through Email8:Mta (`POST /v1/send`).
    Email8,
    /// Email through a generic HTTP SMTP relay (`config.gateway_url`).
    SmtpRelay,
    /// SMS through Twilio's Messages API.
    Twilio,
    /// SMS through Amazon SNS (SigV4 `Publish`).
    Sns,
    /// SMS through VoIP.ms (`POST /api/v1/rest.php`, `method=sendSMS` or
    /// `sendMMS` for a body above the 160-character single-SMS ceiling).
    VoipMs,
    /// SMS through Sentin8:SMS - a self-hosted GSM modem owned by the
    /// environment (`POST /v1/send`).
    Sentin8Sms,
    /// Device push through Sentin8:Push (`POST /v1/deliver`).
    Sentin8Push,
}

impl ProviderKind {
    /// Parse the `post.gateways.provider` value, checking it against the
    /// channel the row declares.
    pub fn parse(channel: &str, provider: &str) -> Result<Self, String> {
        match (channel, provider) {
            ("email", "email8") => Ok(Self::Email8),
            ("email", "smtp_relay") => Ok(Self::SmtpRelay),
            ("sms", "twilio") => Ok(Self::Twilio),
            ("sms", "sns") => Ok(Self::Sns),
            ("sms", "voip.ms") => Ok(Self::VoipMs),
            ("sms", "sentin8:sms") => Ok(Self::Sentin8Sms),
            ("push" | "web_push", "sentin8:push") => Ok(Self::Sentin8Push),
            ("email", other) => Err(format!(
                "unsupported email provider {other:?} (expected email8 or smtp_relay)"
            )),
            ("sms", other) => Err(format!(
                "unsupported sms provider {other:?} (expected twilio, sns, voip.ms or sentin8:sms)"
            )),
            ("push" | "web_push", other) => Err(format!(
                "unsupported push provider {other:?} (expected sentin8:push)"
            )),
            (other, _) => Err(format!("unsupported delivery channel {other:?}")),
        }
    }

    /// The provider's stable name (as stored in `post.gateways.provider`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Email8 => "email8",
            Self::SmtpRelay => "smtp_relay",
            Self::Twilio => "twilio",
            Self::Sns => "sns",
            Self::VoipMs => "voip.ms",
            Self::Sentin8Sms => "sentin8:sms",
            Self::Sentin8Push => "sentin8:push",
        }
    }

    /// Every supported provider for a channel - the admin surface's options.
    pub fn for_channel(channel: &str) -> &'static [&'static str] {
        match channel {
            "email" => &["email8", "smtp_relay"],
            "sms" => &["twilio", "sns", "voip.ms", "sentin8:sms"],
            "push" | "web_push" => &["sentin8:push"],
            _ => &[],
        }
    }
}

/// Whether a credential error should still consume a retry attempt.
///
/// A credential failure is retryable on the curve, but the message is not
/// lost: the row stays pending and the next pass after the credential is
/// fixed delivers it. Keeping it retryable is the right default because a
/// secrets outage is transient.
pub fn is_retryable(err: &ProviderError) -> bool {
    matches!(
        err,
        ProviderError::Retryable(_) | ProviderError::Credential(_)
    )
}

/// A small HTTP client shared by the adapters.
///
/// Installs the platform's PQ crypto provider once per process before
/// building - reqwest panics with "No provider set" otherwise.
pub fn http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = sentin8::tls::crypto::sentin8_pq_provider().install_default();
    });
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| format!("http client build: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_provider_pairs_are_closed() {
        assert_eq!(
            ProviderKind::parse("email", "email8").unwrap(),
            ProviderKind::Email8
        );
        assert_eq!(
            ProviderKind::parse("sms", "twilio").unwrap(),
            ProviderKind::Twilio
        );
        assert_eq!(
            ProviderKind::parse("sms", "sns").unwrap(),
            ProviderKind::Sns
        );
        assert_eq!(
            ProviderKind::parse("sms", "voip.ms").unwrap(),
            ProviderKind::VoipMs
        );
        assert_eq!(
            ProviderKind::parse("sms", "sentin8:sms").unwrap(),
            ProviderKind::Sentin8Sms
        );
        assert_eq!(
            ProviderKind::parse("push", "sentin8:push").unwrap(),
            ProviderKind::Sentin8Push
        );
        // A provider for the wrong channel is refused rather than silently
        // dispatching through the wrong path.
        assert!(ProviderKind::parse("email", "twilio").is_err());
        assert!(ProviderKind::parse("sms", "email8").is_err());
        assert!(ProviderKind::parse("mail", "email8").is_err());
    }

    #[test]
    fn provider_names_round_trip() {
        for channel in ["email", "sms", "push", "web_push"] {
            for name in ProviderKind::for_channel(channel) {
                let kind = ProviderKind::parse(channel, name).expect("declared provider parses");
                assert_eq!(kind.name(), *name);
            }
        }
    }

    #[test]
    fn rate_limit_is_retryable_and_client_error_is_permanent() {
        assert!(matches!(
            classify_status(429, "slow down"),
            Some(ProviderError::Retryable(_))
        ));
        for s in [400, 401, 403, 404, 410] {
            assert!(
                matches!(
                    classify_status(s, "nope"),
                    Some(ProviderError::Permanent(_))
                ),
                "{s} must be permanent"
            );
        }
        for s in [500, 502, 503, 504, 0, 300] {
            assert!(
                matches!(classify_status(s, "odd"), Some(ProviderError::Retryable(_))),
                "{s} must be retryable"
            );
        }
        assert!(classify_status(202, "").is_none());
    }

    #[test]
    fn credential_errors_keep_retrying() {
        assert!(is_retryable(&ProviderError::Credential("no secret".into())));
        assert!(is_retryable(&ProviderError::Retryable("503".into())));
        assert!(!is_retryable(&ProviderError::Permanent(
            "bad number".into()
        )));
    }
}
