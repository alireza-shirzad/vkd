//! A common interface for verifiable key directories (VKDs).
//!
//! A VKD maps labels to values, posts a commitment every epoch, and proves
//! lookups, histories and epoch transitions against those commitments. This
//! crate is the interface only:
//!
//! - [`VkdServer`]: the server (publish, lookup, history, audit proofs);
//! - [`VkdScheme`]: the proof types and the client and auditor verifiers;
//! - [`Wire`]: a canonical byte encoding for commitments and proofs;
//! - [`FastForwardScheme`] / [`FastForwardServer`] (optional): one proof
//!   that a commitment follows from genesis.
//!
//! A directory implements both traits in its own crate; code that works with
//! any directory depends on this crate alone.

#![deny(missing_docs)]

mod error;
mod traits;
pub mod wire;

pub use error::VkdError;
pub use traits::{FastForwardScheme, FastForwardServer, Label, Value, VkdScheme, VkdServer};
pub use wire::Wire;

/// Result type used throughout the crate.
pub type Result<T> = std::result::Result<T, VkdError>;
