// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Post
// SPDX-License-Identifier: Apache-2.0

//! sentin8-post-sdk - per-service SDK mini-facade (SDD §3.1).
//!
//! Re-exports the service's client + contracts crates. No logic, no
//! features (SDD-4b). Consumers import as
//! `use sentin8_post_sdk::{client|contracts}::…`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// post-client - HTTP client (re-export).
pub mod client {
    pub use sentin8_post_client::*;
}

/// post-contracts - wire types + scope constants (re-export).
pub mod contracts {
    pub use sentin8_post_contracts::*;
}
