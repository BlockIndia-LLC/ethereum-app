//! FIDO U2F security key for the dabao (no screen, no PIN), as two processes.
//!
//! * `u2f-key`, the front desk (`main.rs`): the only one that talks to the
//!   host. It does the USB framing (`ctaphid`), answers the framing-level
//!   commands, and passes each U2F command on. It also has a small serial
//!   console for looking at the key and restarting it.
//! * `u2f-approver` (`approver.rs`): holds the secret, watches the touch pad
//!   (`presence`) and signs (`u2f`). It only hears from the front desk,
//!   through one message type (`ipc`).
//!
//! Xous gives each process its own address space, enforced by the chip's MMU:
//! a bug in the code that parses what the host sends can't read the secret
//! out of the approver's memory or skip the touch.
pub mod ctaphid;
pub mod ipc;
pub mod presence;
pub mod store;
pub mod u2f;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
