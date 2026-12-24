-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Post
-- SPDX-License-Identifier: Apache-2.0

-- ── post.gateways.priority (post DESIGN.md §4 "Provider adapters") ────────
--
-- The relay resolves one enabled gateway row per channel in priority
-- order: the first row is the primary, later rows are failover targets on
-- a retryable failure. Without an explicit ordering the provider was
-- whichever row happened to be created first, and two configured providers
-- (for example Twilio primary + SNS failover) could not be expressed.
--
-- `init.sql` carries the column for a fresh database; this migration adds
-- it to databases that already ran v1/v2. `ADD COLUMN IF NOT EXISTS` is
-- idempotent (the same form ai's residency migration uses), so a
-- partially applied run can be retried.
ALTER TABLE post.gateways
    ADD COLUMN IF NOT EXISTS priority INTEGER NOT NULL DEFAULT 100;

CREATE INDEX IF NOT EXISTS idx_post_gateways_channel_priority
    ON post.gateways (channel, priority) WHERE is_enabled = true;
