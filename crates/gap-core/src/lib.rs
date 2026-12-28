//! Core identifiers, error types, configuration, immutable snapshot model, and shared cross-layer
//! traits for the Graph Agent Protocol (`L0`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod artifact;
pub mod clock;
pub mod config;
pub mod context;
pub mod csprng;
pub mod cursor;
pub mod decision;
pub mod error;
pub mod filters;
pub mod hw_profile;
pub mod ids;
pub mod jcs;
pub mod joingraph;
pub mod net;
pub mod ord_map;
pub mod ring;
pub mod runtime_profile;
pub mod secret;
pub mod snapshot;
pub mod telemetry;
pub mod traits;
pub mod transport_mode;

pub use csprng::{csprng_bytes_32, fill_csprng_bytes};
pub use ring::{Resettable, SlotLease, SlotPoolRing};
