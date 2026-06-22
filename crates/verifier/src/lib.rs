//! Keystone reference verifier — the canonical source of truth.
//!
//! The optimistic contracts and (eventually) the ZK circuit are tested by
//! *differential* comparison against this crate: if they disagree with the
//! reference on any input, the reference wins and the other is wrong. To make
//! that meaningful the reference itself is implemented from first principles
//! (it does not delegate to a Bitcoin library) and is in turn cross-checked
//! against an independent implementation on real-block fixtures in the tests.
//!
//! Module map:
//! - [`hash`]    — `sha256d`, the `Hash256` type, Merkle node hashing.
//! - [`u256`]    — 256-bit integer for difficulty/target arithmetic.
//! - [`reader`]  — bounds-checked byte cursor; all parsing goes through it.
//! - [`header`]  — the 80-byte block header and its proof-of-work check.

pub mod builder;
pub mod chain;
pub mod fraud;
pub mod hash;
pub mod header;
pub mod merkle;
pub mod package;
pub mod params;
pub mod reader;
pub mod tx;
pub mod u256;

pub use fraud::{verify_claim, Fraud, OrderParams};
pub use hash::{keccak256, sha256, sha256d, Hash256};
pub use package::ProofPackage;
pub use header::BlockHeader;
pub use u256::U256;
