//! Single integration-test binary: each module is a former `tests/*.rs` crate.
//! One binary links dependencies once; nextest still runs every test in its own process.

#[path = "../delivery.rs"]
mod delivery;
#[path = "../installer.rs"]
mod installer;
#[path = "../owner_hook.rs"]
mod owner_hook;
#[path = "../protocol.rs"]
mod protocol;
