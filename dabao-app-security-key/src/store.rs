//! What the key keeps: three 32-byte slots.
//!
//! * slot 0: the secret every site key is derived from;
//! * slot 1: `MAGIC` and the first 24 bytes of SHA-256(secret), written last,
//!   so a secret is only used once it is completely stored;
//! * slot 2: the signature counter's reserve mark.
//!
//! On the board these are keystore application slots 140..142 (the Ethereum
//! signer uses 132..133, the dabao's BIO configuration 0..123). In the
//! emulator they are a file.
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"U2FKEY01";
const COUNTER_MAGIC: &[u8; 8] = b"U2FCTR01";
pub type Slot = [u8; 32];

const SLOT_SECRET: usize = 0;
const SLOT_HEADER: usize = 1;
const SLOT_COUNTER: usize = 2;

pub trait Slots {
    fn read(&mut self, i: usize) -> Option<Slot>;
    fn write(&mut self, i: usize, data: &Slot) -> bool;
}

/// Keystore application slots (`_Keystore server_`, `AppKeyOp`), as the
/// keystore crate's client does.
#[cfg(target_os = "xous")]
pub struct Keystore(xous::CID);

#[cfg(target_os = "xous")]
impl Keystore {
    const BASE: usize = 140;

    pub fn open() -> Self {
        let xns = xous_names::XousNames::new().unwrap();
        Keystore(xns.request_connection_blocking(keystore_api::SERVER_NAME_KEYS).expect("keystore"))
    }

    /// Whether the keystore refuses a further connection: it does when it was
    /// built to accept a single client (xous-core's `keystore/single-client`)
    /// and this process holds that one. A stock dabao keystore accepts any
    /// number.
    pub fn sealed(&self) -> bool {
        xous_names::XousNames::new()
            .map(|xns| xns.request_connection(keystore_api::SERVER_NAME_KEYS).is_err())
            .unwrap_or(false)
    }

    fn call(&self, op: keystore_api::AppKey) -> keystore_api::AppKey {
        use keystore_api::AppKey;
        let Ok(mut buf) = xous_ipc::Buffer::into_buf(op) else { return AppKey::InternalError };
        if buf.lend_mut(self.0, keystore_api::Opcode::AppKeyOp as u32).is_err() {
            return AppKey::InternalError;
        }
        buf.to_original::<AppKey, _>().unwrap_or(AppKey::InternalError)
    }
}

#[cfg(target_os = "xous")]
impl Slots for Keystore {
    fn read(&mut self, i: usize) -> Option<Slot> {
        use keystore_api::{AppKey, APPKEY_GUARD};
        match self.call(AppKey::ReadRequest { guard: APPKEY_GUARD, index: Self::BASE + i }) {
            AppKey::ReadResponse { data } => Some(data),
            e => {
                log::error!("keystore read: {e:?}");
                None
            }
        }
    }

    fn write(&mut self, i: usize, data: &Slot) -> bool {
        use keystore_api::{AppKey, APPKEY_GUARD};
        match self.call(AppKey::Write { guard: APPKEY_GUARD, index: Self::BASE + i, data: *data }) {
            AppKey::Success => true,
            // not `{e:?}`: an unanswered request still holds the data
            e @ (AppKey::AccessDenied | AppKey::WriteError | AppKey::InternalError) => {
                log::error!("keystore write: {e:?}");
                false
            }
            _ => {
                log::error!("keystore write: unexpected reply");
                false
            }
        }
    }
}

/// Emulator: a host file, `U2F_KEY_STORE` or `target/u2f-key-store.bin` in
/// this crate. Not secret.
#[cfg(not(target_os = "xous"))]
pub struct HostFile(std::path::PathBuf);

#[cfg(not(target_os = "xous"))]
impl HostFile {
    const SIZE: usize = 3 * 32;

    pub fn open() -> Self {
        let path = std::env::var_os("U2F_KEY_STORE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/u2f-key-store.bin"));
        log::info!("emulated storage: {path:?} (not secret)");
        HostFile(path)
    }

    fn load(&self) -> Vec<u8> {
        std::fs::read(&self.0).ok().filter(|d| d.len() == Self::SIZE).unwrap_or_else(|| vec![0; Self::SIZE])
    }
}

#[cfg(not(target_os = "xous"))]
impl Slots for HostFile {
    fn read(&mut self, i: usize) -> Option<Slot> {
        self.load()[32 * i..32 * i + 32].try_into().ok()
    }

    fn write(&mut self, i: usize, data: &Slot) -> bool {
        let mut d = self.load();
        d[32 * i..32 * i + 32].copy_from_slice(data);
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        std::fs::write(&self.0, d).map_err(|e| log::error!("can't write {:?}: {e}", self.0)).is_ok()
    }
}

fn header(secret: &[u8; 32]) -> Slot {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(MAGIC);
    h[8..].copy_from_slice(&Sha256::digest(secret)[..24]);
    h
}

/// The stored secret, if a complete one is stored.
pub fn load(slots: &mut impl Slots) -> Option<Zeroizing<[u8; 32]>> {
    let h = slots.read(SLOT_HEADER)?;
    if &h[..8] != MAGIC {
        return None;
    }
    let secret = Zeroizing::new(slots.read(SLOT_SECRET)?);
    (header(&secret) == h).then_some(secret)
}

/// 32 bytes from the chip TRNG: the TRNG service (`getrandom`) and the
/// kernel's hardware entropy pool (server IDs), mixed with SHA-256.
fn fresh_secret() -> Zeroizing<[u8; 32]> {
    let mut pool = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut pool[..32]).expect("TRNG");
    for chunk in pool[32..].chunks_mut(16) {
        let id = xous::create_server_id().expect("kernel entropy").to_array();
        for (j, w) in id.iter().enumerate() {
            chunk[4 * j..4 * j + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    let mut h = Sha256::new();
    h.update(b"u2f-key/secret/v1");
    h.update(&pool[..]);
    Zeroizing::new(h.finalize().into())
}

/// The stored secret, or a new one stored on first boot. The second value
/// says whether it was just made.
pub fn load_or_create(slots: &mut impl Slots) -> (Zeroizing<[u8; 32]>, bool) {
    if let Some(s) = load(slots) {
        return (s, false);
    }
    let secret = fresh_secret();
    // secret first, header last: a power cut in between leaves no secret
    if !(slots.write(SLOT_SECRET, &secret) && slots.write(SLOT_HEADER, &header(&secret))) {
        panic!("can't store the key's secret");
    }
    match load(slots) {
        Some(s) if *s == *secret => {}
        _ => panic!("the key's secret doesn't read back"),
    }
    (secret, true)
}

/// The signature counter: a number that only goes up, sent with every login
/// so a site can notice a cloned key.
///
/// Storing every value would wear the memory for nothing. Instead a reserve
/// mark is stored, `STEP` ahead: the counter may run up to the mark without a
/// write, and after a restart it continues from the mark. It can skip values
/// but never repeats one.
pub struct Counter<S: Slots> {
    slots: S,
    value: u32,
    reserved: u32,
}

impl<S: Slots> Counter<S> {
    const STEP: u32 = 64;

    fn mark(slot: &Slot) -> Option<u32> {
        (&slot[..8] == COUNTER_MAGIC).then(|| u32::from_le_bytes(slot[8..12].try_into().unwrap()))
    }

    /// Continue from the stored mark (0 if there is none yet).
    pub fn load(mut slots: S) -> Result<Self, &'static str> {
        let slot = slots.read(SLOT_COUNTER).ok_or("can't read the counter")?;
        let value = Self::mark(&slot).unwrap_or(0);
        Ok(Counter { slots, value, reserved: value })
    }

    /// The next value, never one that was given out before.
    pub fn next(&mut self) -> Result<u32, &'static str> {
        let next = self.value.checked_add(1).ok_or("the counter is used up")?;
        if next > self.reserved {
            let reserved = next.saturating_add(Self::STEP - 1);
            let mut slot = [0u8; 32];
            slot[..8].copy_from_slice(COUNTER_MAGIC);
            slot[8..12].copy_from_slice(&reserved.to_le_bytes());
            if !self.slots.write(SLOT_COUNTER, &slot) {
                return Err("can't store the counter");
            }
            // only trust a mark that reads back
            match self.slots.read(SLOT_COUNTER).as_ref().and_then(Self::mark) {
                Some(stored) if stored == reserved => self.reserved = reserved,
                _ => return Err("the counter doesn't read back"),
            }
        }
        self.value = next;
        Ok(next)
    }

    pub fn value(&self) -> u32 {
        self.value
    }
}

#[cfg(test)]
pub mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;

    /// Slots in memory; clones share them, as two boots share the chip.
    #[derive(Default, Clone)]
    pub struct Mem {
        pub slots: Rc<RefCell<[Slot; 3]>>,
        pub writes: Rc<RefCell<u32>>,
        pub broken: Rc<RefCell<bool>>,
    }

    impl Slots for Mem {
        fn read(&mut self, i: usize) -> Option<Slot> {
            Some(self.slots.borrow()[i])
        }

        fn write(&mut self, i: usize, data: &Slot) -> bool {
            if *self.broken.borrow() {
                return false;
            }
            self.slots.borrow_mut()[i] = *data;
            *self.writes.borrow_mut() += 1;
            true
        }
    }

    #[test]
    fn a_secret_is_only_used_once_its_header_is_stored() {
        let mut m = Mem::default();
        assert!(load(&mut m).is_none());
        m.slots.borrow_mut()[SLOT_SECRET] = [7; 32];
        assert!(load(&mut m).is_none(), "secret without header");
        m.slots.borrow_mut()[SLOT_HEADER] = header(&[7; 32]);
        assert_eq!(*load(&mut m).unwrap(), [7; 32]);
        m.slots.borrow_mut()[SLOT_SECRET][5] ^= 1;
        assert!(load(&mut m).is_none(), "header of another secret");
    }

    #[test]
    fn the_counter_never_repeats_and_rarely_writes() {
        let m = Mem::default();
        let mut c = Counter::load(m.clone()).unwrap();
        let first: Vec<u32> = (0..100).map(|_| c.next().unwrap()).collect();
        assert_eq!(first, (1..=100).collect::<Vec<u32>>());
        assert_eq!(*m.writes.borrow(), 2, "two reserve marks for 100 signatures");

        // a restart continues from the mark: above everything given out
        let mut c = Counter::load(m.clone()).unwrap();
        assert!(c.next().unwrap() > 100);

        // if the mark can't be stored, no number is given out
        *m.broken.borrow_mut() = true;
        let mut c = Counter::load(m.clone()).unwrap();
        assert!(c.next().is_err());
    }
}
