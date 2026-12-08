//! Personal Grid core library.
//!
//! Security invariants (enforced by types and tests, see docs/):
//!  * no `unsafe` code;
//!  * secret key material is never `Clone`/`Serialize`/`Debug`-printable;
//!  * discovery is untrusted input; authentication and authorization are
//!    separate decisions made in separate modules.
#![forbid(unsafe_code)]

pub mod app;
pub mod audit;
pub mod authorization;
pub mod cli;
pub mod crypto;
pub mod devices;
pub mod discovery;
pub mod integrations;
pub mod network;
pub mod pairing;
pub mod storage;
pub mod sync;