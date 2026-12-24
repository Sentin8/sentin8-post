# Design Doc: Sentin8:Post - Multi-Channel Message Delivery
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](../LICENSE)
[![Docs](https://img.shields.io/badge/docs/read-3aa757.svg)](https://sentin8.dev/docs/services/post)
[![Website](https://img.shields.io/badge/website-sentin8.dev-1a73e8.svg)](https://sentin8.dev)

## 1. Summary

Sentin8:Post is the platform's message-delivery service. Messages are
enqueued into a durable `inbox` (same-transaction as the domain
change), drained by a hybrid LISTEN/NOTIFY + safety-poll relay, and
delivered through an in-app "View" channel plus Bus-produced
`notification.received` events (the BFF's WebSocket consumer pushes
them to connected apps) and external gateways (email/push/SMS -
provider-backed).

## 2. Motivation

- **Messages must not vanish.** A domain event that triggers a
  notification must not lose it if the consumer is down; the outbox +
  inbox pattern makes send and deliver independently durable.
- **One delivery surface, many channels.** In-app, push, email, and
  future SMS channels all compose over one message record - the
  sender declares the message; delivery channel resolution is Post's
  job.
- **Real-time plus reliability.** Users expect millisecond in-app
  notifications; the hybrid relay (LISTEN/NOTIFY wake + 5s safety
  poll) gives latency without depending on notifications for
  correctness.
- **Gateway credentials by reference.** External channel credentials
  (SMTP keys, FCM tokens) resolve through the shared Secrets chain at
  delivery time - never stored in rows.

## 3. Architecture & High-Level Design

```mermaid
sequenceDiagram
    participant S as Producing service
    participant PO as Sentin8:Post
    participant IN as post.inbox
    participant B as Sentin8:Bus
    participant C as BFF ws consumer
    participant G as External provider (email8 / sms / push)
    S->>PO: POST /v1/messages (or outbox → produce API)
    PO->>IN: INSERT inbox row (same tx as domain write)
    Note over IN: AFTER INSERT trigger → pg_notify
    PO->>PO: Relay wakes (ms) / 5s safety poll
    PO->>PO: 1. View-channel delivery (instant)
    PO->>C: 2. notification.received → Bus event
    PO->>C: ws push to user's app
    PO->>G: 3. external channels (email8 / twilio / sns / voip.ms / sentin8:push)
    PO->>IN: 4. mark delivered
```

- **Relay model** - `PgListener` on `post_inbox_changed` wakes the
  relay in milliseconds; a 5-second safety poll catches missed
  notifications and recovers from crashes (same model as Bus).
- **Channel resolution** - every message gets the View channel (always
  available); configured gateways (`sentin8_post_gateways`) add
  external channels; gateway `config` JSONB may carry a
  `{"secret_ref": "backend://path"}` resolved at delivery time.
- **Unread counts** - mark-read produces
  `sentin8:notification:read` events so every user device's badge
  updates.

## 4. Key Traits and Data Structures

- **`inbox`** - the durable message queue (RLS env-scoped, AFTER
  INSERT trigger → `pg_notify('post_inbox_changed')`).
- **`sentin8_post_gateways`** - per-env delivery gateway
  configuration (channel type, secret reference, enabled flag).
- **`ProduceRequest`** - the Bus contract Post uses for
  `notification.received` / `notification:read` events (envelope
  carries user, category, resource refs, unread count).
- **Delivery record** - per-message status transitions
  (`pending → delivered` with channel receipts).
- **Service SDK (`sdk/`)** - a cargo workspace with `post-contracts` (the
  send/list/detail/read/DLQ wire types the handlers serve and the client
  sends) and `post-client` (`PostClient`, a certificate-presenting HTTP
  client: `send`, `list_messages`, `get_message`, `get_content`,
  `mark_read`, `list_dlq`, `replay_dlq`). Consumers pin the repo by git tag
  `post-sdk-vX.Y.Z` through the `sentin8-post-sdk` facade.

## 5. Rationale, Trade-offs, and Alternatives

- **Inbox + relay over direct delivery.** The producer writes one inbox
  row in the same transaction as its domain change - the notification
  becomes as durable as the domain fact itself. Direct HTTP delivery
  would either couple the producer to Post's availability or lose
  notifications on failure.
- **Hybrid LISTEN/NOTIFY + safety poll.** Pure LISTEN misses
  notifications during connection blips; pure polling adds up to
  interval latency. Hybrid gives millisecond wakeups with a bounded
  catch-up - the same model Bus uses, so operators know one pattern.
- **View channel always delivered.** The in-app record is the source
  of truth; external channels are additive (a FCM outage never loses
  the message). External channels are retries, not the record.
- **Events for in-app push.** The relay produces
  `notification.received` and the BFF's WebSocket consumer pushes to
  the user's connected app - Post stays unidirectional; the
  transport-tier rule (WS only for chat, SSE for pushes, HTTP for
  queries) is respected by producing through the Bus instead of
  opening a Post→BFF socket.
- **Secret references for gateway credentials.** `*_ref` config keys
  resolve tenant-scoped via the shared Secrets chain at delivery time -
  a DB dump never contains provider keys, and rotation needs no restart.
- **Real provider adapters per channel.** Each channel dispatches through
  a configured provider, selected per environment with priority ordering
  (first enabled row is primary, later rows are failover): email via
  `email8` (`POST {email8-mta}/v1/send`, M2M workload certificate) or
  `smtp_relay`; SMS via `twilio`, `sns` (AWS SigV4), or `voip.ms`; push / web_push
  via `sentin8:push`. A retryable failure fails over to the next route
  and follows the backoff curve; a permanent failure lands in the DLQ
  directly. The rendered subject/body (templates) flow to the adapter;
  row literals are the fallback.
- **Idempotent mark-read events.** Idempotency keys
  (`{action}-{message_id}`) make at-least-once delivery
  effectively-once for badge counters.
- **Rejected: per-service notification emitters.** Every service would
  re-implement channel resolution, retries, and receipts; Post
  centralizes delivery so one gateway config change covers the
  platform.
- **Rejected: Postgres-only queues with polling consumers.** The same
  latency/reliability trade-off as Bus; the hybrid relay resolves it.

## 6. Internal Implementation & Invariants (Private Design)

- **Invariants:**
  - Every message send writes the inbox row in the SAME transaction as
    the domain change (inbox-first; a Post outage never loses a
    notification).
  - The relay delivers View-channel first (the record), then external
    gateways (best-effort, receipted).
  - Gateway credentials resolve at delivery time from secret
    references - never stored plaintext; resolved values are held only
    for the duration of the delivery.
  - Event names follow `vertical:service:resource:operation` (colons
    only) - pinned by tests.
  - RLS context is set on the same connection inside the same
    transaction as every inbox/gateway query.
  - Marked-delivered messages are terminal (no double delivery);
    a replayed relay pass skips delivered rows.
- **Boot (shell-owned).** The shell owns the listener stack; Post
  builds its capped pool, consumes the Shield engine, spawns the
  inbox relay (PgListener + safety poll), and mounts the API + admin
  UI (with the shared Shield policy-admin surface mounted in routes).
- **Policy admin.** Post exposes the full Shield policy-admin surface
  (policy sets, relations, attributes, Policy Studio aliases) - the
  shared implementation, not a fork.

## 7. Unresolved Questions / Future Designs

- Per-channel provider configuration is env-tiered with priority
  failover; a new provider is a new `ProviderKind` + adapter behind the
  same dispatch seam.
- User-level channel preferences live in `notification_preferences`
  (`(env, user) → muted_categories[], quiet-hours window`); the relay's
  fan-out filter consults them before external channels attempt - the
  View channel always delivers (post DESIGN §10).
- Read receipts are emitted as `sentin8:post:notification:read` events
  on mark-read (local outbox, post DESIGN §4).
- Message templates live in `post.templates` (`(env, key, locale) →
  subject/body`), rendered at delivery time with `{{var}}` substitution;
  branding (`primary_color`, `logo_url`) resolves from `sys.branding`
  into the render vars (env override over org base, non-empty wins).
  A producer requests one via `metadata.template_key` (+ optional
  `metadata.locale` / `metadata.template_vars`); an unresolvable
  template falls back to the producer's literal subject/body.

---

**Architecture & Design:** sentin8:post and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
