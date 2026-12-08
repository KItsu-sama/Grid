// Authorization: policy + permissions for peers. Authentication != authorization:
// nothing in `network` or `pairing` grants a capability; every request is
// re-checked here against the trust store (see `ops`).
pub mod ops;
pub mod permissions;
pub mod policy;
