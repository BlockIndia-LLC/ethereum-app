//! The threshold signing party of the dabao signer, for a web page.
//!
//! It is the board's own code (`../src/mpc.rs` and the wire protocol), so a
//! page is a party like any board. What differs is around it:
//!
//! * random numbers come from the browser (`crypto.getRandomValues`);
//! * the share is kept wherever the page keeps it (`host_slot_*`). A browser
//!   has no sealed storage like the board's keystore;
//! * approval is the page's business (`host_confirm`): a click, not a touch.
//!
//! No wasm-bindgen: the page calls `alloc`, writes a request (the custom-CBOR
//! message, without the type byte), calls `handle` and reads the reply at
//! `reply_ptr`.
use std::cell::RefCell;
use std::time::Duration;

#[path = "../../src/confirm.rs"]
pub mod confirm;
#[path = "../../src/mpc.rs"]
pub mod mpc;
#[allow(dead_code)]
#[path = "../../src/protocol.rs"]
pub mod protocol;

/// Where `mpc` expects the storage trait.
pub mod signer {
    pub mod store {
        pub type Slot = [u8; 32];

        pub trait Slots {
            fn read(&mut self, i: usize) -> Option<Slot>;
            fn write(&mut self, i: usize, data: &Slot) -> bool;
        }
    }
}

/// The version the party reports, and shows where it has a display.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

use confirm::{Confirm, Decision};
use protocol::{ErrorCode, Request};
use signer::store::{Slot, Slots};

#[link(wasm_import_module = "env")]
extern "C" {
    fn host_random(ptr: *mut u8, len: usize);
    /// 1 if the slot was read (an empty slot reads as zeros).
    fn host_slot_read(i: u32, ptr: *mut u8) -> i32;
    fn host_slot_write(i: u32, ptr: *const u8) -> i32;
    /// 1 if the person at the page approved this request.
    fn host_confirm() -> i32;
}

fn random(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    unsafe { host_random(buf.as_mut_ptr(), buf.len()) };
    Ok(())
}
getrandom::register_custom_getrandom!(random);

struct Page;

impl Slots for Page {
    fn read(&mut self, i: usize) -> Option<Slot> {
        let mut slot = [0u8; 32];
        (unsafe { host_slot_read(i as u32, slot.as_mut_ptr()) } == 1).then_some(slot)
    }

    fn write(&mut self, i: usize, data: &Slot) -> bool { unsafe { host_slot_write(i as u32, data.as_ptr()) == 1 } }
}

impl Confirm for Page {
    fn how(&self) -> &'static str { "approve on the page" }

    fn timeout(&self) -> Duration { Duration::from_secs(0) }

    fn confirm(&mut self) -> Decision {
        if unsafe { host_confirm() } == 1 { Decision::Approved } else { Decision::TimedOut("not approved on the page".into()) }
    }

    fn probe(&mut self) -> String { String::new() }
}

thread_local! {
    static PARTY: RefCell<mpc::Mpc> = RefCell::new(mpc::Mpc::default());
    static REPLY: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr` and `len` are those of an earlier `alloc`.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) { drop(Vec::from_raw_parts(ptr, 0, len.max(1))) }

/// Answer one request; returns the length of the reply, which is at `reply_ptr`.
///
/// # Safety
/// `ptr` points at `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn handle(ptr: *const u8, len: usize) -> usize {
    let message = core::slice::from_raw_parts(ptr, len);
    let reply = match protocol::decode_request(message) {
        Ok(Request::Mpc(req)) => PARTY.with(|p| p.borrow_mut().request(&req, &mut Page, &mut Page)),
        Ok(Request::GetVersion) => protocol::version_response(env!("CARGO_PKG_VERSION")),
        Ok(_) => protocol::error_response(ErrorCode::Unsupported, "this party only answers mpc requests"),
        Err(e) => protocol::error_response(e, "bad request"),
    };
    REPLY.with(|r| {
        *r.borrow_mut() = reply;
        r.borrow().len()
    })
}

#[no_mangle]
pub extern "C" fn reply_ptr() -> *const u8 { REPLY.with(|r| r.borrow().as_ptr()) }
