//! Threshold signing: this board holds one share of a key, other parties hold
//! the others, and any two of them produce one ordinary Schnorr signature
//! together (FROST, secp256k1, BIP-340; 2-of-2 or 2-of-3). The whole key never
//! exists anywhere, not at key generation and not while signing.
//!
//! The host only carries messages between the parties, and each board checks
//! what it is given:
//!
//! * key generation has no dealer (`keygen-1..3`); the share is stored, in the
//!   keystore, only after a touch;
//! * the one secret message of key generation (each party's contribution to
//!   every other party's share) is encrypted to its recipient. With three
//!   parties a host that could read those would learn the key;
//! * every party ends key generation with a "setup check": a short hash of the
//!   key and of everything every party published. If the host swapped
//!   anything on the way, the checks differ. Compare them once, on a computer
//!   you trust (`mpc-status`);
//! * a signature needs a touch on *each* signing board (`sign-1`), and a board
//!   only completes it (`sign-2`) for the message it was touched for;
//! * a nonce is used once: `sign-2` consumes it, whether it succeeds or not.
//!
//! A signature is for the shared key itself, or, if the request says so, for
//! the key's Taproot output key (BIP-341, key path only, as BIP-86 derives
//! it): that is the key behind an ordinary `bc1p...` Bitcoin address.
//!
//! What is not covered: the board still can't show the message it is asked to
//! sign (the build with a display does that), a host that withholds messages
//! can stop a signature, though it can't forge one, and a lost share can't be
//! replaced yet.
use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use frost::keys::dkg;
use frost::keys::{KeyPackage, PublicKeyPackage, Tweak};
use frost::Identifier;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

use crate::confirm::{Confirm, Decision};
use crate::protocol::{self, ErrorCode, MpcRequest};
use crate::signer::store::{Slot, Slots};

/// First slot of the share, counted from the burner seed's first. On the board
/// that is keystore application slot 160 (header) and 161..180 (data): clear of
/// the seed (132..133) and of the security key build's slots (140..142).
const FIRST_SLOT: usize = 28;
/// Slots of 32 bytes after the header slot: room for the share, the group's
/// public data (which grows with the number of parties) and the setup check.
const DATA_SLOTS: usize = 20;
const MAGIC: &[u8; 8] = b"MPCKEY02";
/// A board has room for two shares, each a header slot and its data slots: the share of the key
/// in use, and the share of a next key, kept until the next key is put in use. On the board the
/// second area is keystore application slots 181..201.
const AREA: usize = 1 + DATA_SLOTS;
/// Says which of the two areas holds the key in use: slot 202 on the board. It is one slot, so
/// changing keys is one write: there is no moment at which the board holds neither share.
const WHICH_SLOT: usize = FIRST_SLOT + 2 * AREA;
const WHICH_MAGIC: &[u8; 8] = b"MPCWHICH";
/// Longest message accepted for signing.
const MAX_MESSAGE: usize = 4096;
/// Most parties a key is split between. Two of them sign.
const MAX_PARTIES: u8 = 3;
const KEY_LEN: usize = 33;
const CHECK_LEN: usize = 8;

type Failure = (ErrorCode, String);
type Check = [u8; CHECK_LEN];

fn invalid(what: &str) -> Failure { (ErrorCode::InvalidRequest, what.into()) }

fn bad<E: core::fmt::Debug>(what: &'static str) -> impl Fn(E) -> Failure {
    move |e| (ErrorCode::InvalidRequest, format!("{what}: {e:?}"))
}

fn internal<E: core::fmt::Debug>(what: &'static str) -> impl Fn(E) -> Failure {
    move |e| (ErrorCode::Internal, format!("{what}: {e:?}"))
}

fn ident(n: u8) -> Result<Identifier, Failure> { Identifier::try_from(n as u16).map_err(internal("identifier")) }

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

/// This party's key for the encrypted step of one key generation. Made new
/// each time, used for that key generation only.
struct Channel {
    secret: k256::NonZeroScalar,
    public: [u8; KEY_LEN],
}

impl Channel {
    fn new() -> Self {
        let secret = k256::NonZeroScalar::random(&mut OsRng);
        let point = k256::PublicKey::from_secret_scalar(&secret).to_encoded_point(true);
        let mut public = [0u8; KEY_LEN];
        public.copy_from_slice(point.as_bytes());
        Channel { secret, public }
    }

    /// The key for the one message `from` sends `to`; both ends compute the same.
    fn key(&self, theirs: &[u8], from: u8, to: u8) -> Result<[u8; 32], Failure> {
        let theirs = k256::PublicKey::from_sec1_bytes(theirs).map_err(bad("a party's setup key"))?;
        let shared = (theirs.to_projective() * *self.secret).to_affine().to_encoded_point(false);
        let x = shared.x().ok_or((ErrorCode::Internal, "no shared point".into()))?;
        let mut h = Sha256::new();
        h.update(b"dabao-mpc-keygen-v1");
        h.update(x);
        h.update([from, to]);
        Ok(h.finalize().into())
    }
}

// Each key encrypts exactly one message, so the nonce is constant.
fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, Failure> {
    ChaCha20Poly1305::new(Key::from_slice(key)).encrypt(Nonce::from_slice(&[0; 12]), plain).map_err(internal("seal"))
}

fn open(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, Failure> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(Nonce::from_slice(&[0; 12]), sealed)
        .map_err(|_| invalid("a setup message was changed on the way, or is not for this party"))
}

/// What every party must have seen the same way for the key to be trusted:
/// the key, and what each party published in the first step.
fn setup_check(group: &[u8], total: u8, published: &BTreeMap<u8, Vec<u8>>) -> Check {
    let mut h = Sha256::new();
    h.update(b"dabao-mpc-setup-v1");
    h.update(group);
    h.update([total]);
    for (id, bytes) in published {
        h.update([*id]);
        h.update((bytes.len() as u16).to_be_bytes());
        h.update(bytes);
    }
    let mut check = [0u8; CHECK_LEN];
    check.copy_from_slice(&h.finalize()[..CHECK_LEN]);
    check
}

/// `parts` as "party number, then bytes", one per party; numbers are distinct.
fn numbered(parts: &[Vec<u8>], total: u8) -> Result<BTreeMap<u8, &[u8]>, Failure> {
    let mut out = BTreeMap::new();
    for part in parts {
        let (&id, body) = part.split_first().ok_or(invalid("an empty part"))?;
        if id == 0 || id > total || out.insert(id, body).is_some() {
            return Err(invalid("each part starts with its party's number, once"));
        }
    }
    Ok(out)
}

/// The parts from every party but `me`.
fn from_others(parts: &[Vec<u8>], me: u8, total: u8) -> Result<BTreeMap<u8, &[u8]>, Failure> {
    let parts = numbered(parts, total)?;
    if parts.len() != total as usize - 1 || parts.contains_key(&me) {
        return Err(invalid("one part from every other party"));
    }
    Ok(parts)
}

enum Keygen {
    Idle,
    One {
        me: u8,
        total: u8,
        secret: dkg::round1::SecretPackage,
        channel: Channel,
        /// What this party published: its setup key, then its first package.
        published: Vec<u8>,
    },
    Two {
        me: u8,
        total: u8,
        secret: dkg::round2::SecretPackage,
        channel: Channel,
        peers: BTreeMap<Identifier, dkg::round1::Package>,
        /// What every party published, this one included.
        published: BTreeMap<u8, Vec<u8>>,
    },
}

/// The state that lives between two requests. It is in memory only: a restart
/// in the middle of a key generation or a signature abandons it.
pub struct Mpc {
    keygen: Keygen,
    /// The message this board was touched for, the nonce made for it, and the key it is for.
    signing: Option<(Vec<u8>, frost::round1::SigningNonces, Which)>,
}

/// One of the two keys a board can hold a share of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Which {
    /// The key in use.
    Current,
    /// A new key, created while the current one is still in use.
    Next,
}

/// Whether the key in use is in the second area. A board that never changed keys has nothing in
/// the slot that says so, and its share is in the first.
fn second_in_use(slots: &mut dyn Slots) -> bool {
    matches!(slots.read(WHICH_SLOT), Some(s) if &s[..8] == WHICH_MAGIC && s[8] == 1)
}

/// The header slot of the area that holds `which`.
fn area(slots: &mut dyn Slots, which: Which) -> usize {
    let second = second_in_use(slots) != (which == Which::Next);
    FIRST_SLOT + if second { AREA } else { 0 }
}

/// Erase the share in the area at `base`: the header first, so that half-erased data is never used.
fn erase(slots: &mut dyn Slots, base: usize) -> bool {
    (0..AREA).all(|i| slots.write(base + i, &[0u8; 32]))
}

fn header(blob: &[u8], key_len: usize) -> Slot {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(MAGIC);
    h[8..10].copy_from_slice(&(key_len as u16).to_be_bytes());
    h[10..12].copy_from_slice(&(blob.len() as u16).to_be_bytes());
    h[12..].copy_from_slice(&Sha256::digest(blob)[..20]);
    h
}

/// Store the share, the group's public data and the setup check: the data
/// first and the header last, so a share is only used once it is completely stored.
fn save(
    slots: &mut dyn Slots,
    which: Which,
    key: &KeyPackage,
    group: &PublicKeyPackage,
    check: &Check,
) -> Result<(), Failure> {
    let base = area(slots, which);
    let key_bytes = key.serialize().map_err(internal("share"))?;
    let mut blob = key_bytes.clone();
    blob.extend_from_slice(&group.serialize().map_err(internal("group"))?);
    blob.extend_from_slice(check);
    if blob.len() > DATA_SLOTS * 32 {
        return Err((ErrorCode::Internal, format!("the share needs {} bytes of storage", blob.len())));
    }
    let failed = || (ErrorCode::Internal, "can't store the share".to_string());
    // an old header must not describe half-written new data
    if !slots.write(base, &[0u8; 32]) {
        return Err(failed());
    }
    for (i, chunk) in blob.chunks(32).enumerate() {
        let mut slot = [0u8; 32];
        slot[..chunk.len()].copy_from_slice(chunk);
        if !slots.write(base + 1 + i, &slot) {
            return Err(failed());
        }
    }
    if !slots.write(base, &header(&blob, key_bytes.len())) {
        return Err(failed());
    }
    match load(slots, which) {
        Some((k, _, _)) if k.serialize().ok() == Some(key_bytes) => Ok(()),
        _ => Err((ErrorCode::Internal, "the share doesn't read back".into())),
    }
}

/// The stored share, group data and setup check, if a complete share is stored.
fn load(slots: &mut dyn Slots, which: Which) -> Option<(KeyPackage, PublicKeyPackage, Check)> {
    let base = area(slots, which);
    let h = slots.read(base)?;
    if &h[..8] != MAGIC {
        return None;
    }
    let key_len = u16::from_be_bytes([h[8], h[9]]) as usize;
    let len = u16::from_be_bytes([h[10], h[11]]) as usize;
    if key_len + CHECK_LEN > len || len > DATA_SLOTS * 32 {
        return None;
    }
    let mut blob = Vec::with_capacity(len.div_ceil(32) * 32);
    for i in 0..len.div_ceil(32) {
        blob.extend_from_slice(&slots.read(base + 1 + i)?);
    }
    blob.truncate(len);
    if header(&blob, key_len) != h {
        return None;
    }
    let key = KeyPackage::deserialize(&blob[..key_len]).ok()?;
    let group = PublicKeyPackage::deserialize(&blob[key_len..len - CHECK_LEN]).ok()?;
    let mut check = [0u8; CHECK_LEN];
    check.copy_from_slice(&blob[len - CHECK_LEN..]);
    blob.iter_mut().for_each(|b| *b = 0);
    Some((key, group, check))
}

fn stored(slots: &mut dyn Slots, which: Which) -> Result<(KeyPackage, PublicKeyPackage), Failure> {
    let why = match which {
        Which::Current => "this board holds no share: generate a key first",
        Which::Next => "this board holds no share of a next key: create the next key first",
    };
    let (key, group, _) = load(slots, which).ok_or((ErrorCode::NotReady, why.to_string()))?;
    Ok((key, group))
}

/// The script of the Taproot address of the key `group` is for.
fn own_script(group: &PublicKeyPackage) -> Result<Vec<u8>, Failure> {
    let output = group.clone().tweak::<&[u8]>(None).verifying_key().serialize().map_err(internal("output key"))?;
    Ok([&[0x51, 0x20][..], &output[1..]].concat())
}

// ---- what a board with a screen shows: 10 lines of 20 characters, RGB565 colours
const COLS: usize = 20;
const ROWS: usize = 10;
const WHITE: u16 = 0xffff;
const YELLOW: u16 = 0xffe0;
const CYAN: u16 = 0x07ff;
const GREEN: u16 = 0x07e0;
const ORANGE: u16 = 0xfd20;
const RED: u16 = 0xf800;
const GREY: u16 = 0xc618;

type ScreenLine = (u16, String);

// ---- what a board with a status light shows: dim, so it can be looked at
/// Idle.
const LIGHT_BLUE: (u8, u8, u8) = (0, 0, 28);
/// Waiting for a touch.
const LIGHT_AMBER: (u8, u8, u8) = (48, 22, 0);
/// Approved, signed or stored.
const LIGHT_GREEN: (u8, u8, u8) = (0, 36, 0);
/// Not approved, or something failed.
const LIGHT_RED: (u8, u8, u8) = (48, 0, 0);
/// How long green or red stays before the light is blue again.
const LIGHT_NEWS: std::time::Duration = std::time::Duration::from_secs(5);

fn wrap(colour: u16, text: &str, width: usize) -> Vec<ScreenLine> {
    let all: Vec<char> = text.chars().collect();
    all.chunks(width.max(1)).map(|c| (colour, c.iter().collect())).collect()
}

/// The screen for one signing request. Text that is all printable is shown as
/// text (a long one is cut, and says so); anything else as a fingerprint: the
/// 32 bytes themselves, or the SHA-256 of a longer message.
fn sign_lines(message: &[u8], share: u8, prompt: &str, rows: usize) -> Vec<ScreenLine> {
    let mut lines = wrap(YELLOW, &format!("SIGN WITH SHARE {share}"), COLS);
    if message.iter().all(|b| (b' '..=b'~').contains(b)) {
        let mut body = wrap(WHITE, &String::from_utf8_lossy(message), COLS);
        let room = rows - 3;
        if body.len() > room {
            body.truncate(room);
            lines.extend(body);
            lines.extend(wrap(ORANGE, &format!("...of {} bytes", message.len()), COLS));
        } else {
            lines.extend(body);
        }
    } else if message.len() == 32 {
        lines.extend(wrap(GREY, "Not text. It is:", COLS));
        lines.extend(wrap(CYAN, &hex(message), 16));
    } else {
        lines.extend(wrap(GREY, &format!("{} bytes, SHA-256:", message.len()), COLS));
        lines.extend(wrap(CYAN, &hex(&Sha256::digest(message)), 16));
    }
    lines.extend(wrap(GREEN, prompt, COLS));
    lines
}

/// A Bitcoin payment, as a board with a screen reads it: the transaction and
/// the coins it spends, from which the board works out both what to show and
/// the message to sign (BIP-341: Taproot key path, all inputs and outputs).
///
/// `btc1 || input index || transaction without witnesses || for each input:
/// the amount (8 bytes) and the script of the coin it spends`.
mod bitcoin {
    use sha2::{Digest, Sha256};

    const UNREADABLE: &str = "not a Bitcoin payment this board can read";

    pub struct Output {
        pub value: u64,
        pub script: Vec<u8>,
    }

    pub struct Payment {
        /// The message a signature for input `index` is made for.
        pub sighash: [u8; 32],
        pub outputs: Vec<Output>,
        /// What the inputs hold beyond what the outputs pay.
        pub fee: u64,
    }

    struct Reader<'a>(&'a [u8]);

    impl<'a> Reader<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
            if self.0.len() < n {
                return Err(UNREADABLE);
            }
            let (head, rest) = self.0.split_at(n);
            self.0 = rest;
            Ok(head)
        }

        fn u64(&mut self) -> Result<u64, &'static str> {
            let mut b = [0u8; 8];
            b.copy_from_slice(self.take(8)?);
            Ok(u64::from_le_bytes(b))
        }

        /// A count or a length (Bitcoin's "compact size"), up to two bytes.
        fn count(&mut self) -> Result<usize, &'static str> {
            match self.take(1)?[0] {
                n @ 0..=0xfc => Ok(n as usize),
                0xfd => {
                    let b = self.take(2)?;
                    let n = u16::from_le_bytes([b[0], b[1]]) as usize;
                    if n < 0xfd { Err(UNREADABLE) } else { Ok(n) }
                }
                _ => Err(UNREADABLE),
            }
        }
    }

    fn compact(n: usize) -> Vec<u8> {
        if n < 0xfd { vec![n as u8] } else { vec![0xfd, n as u8, (n >> 8) as u8] }
    }

    pub fn read(shown: &[u8]) -> Result<Payment, &'static str> {
        let mut r = Reader(shown.strip_prefix(b"btc1").ok_or(UNREADABLE)?);
        let index = r.take(1)?[0] as usize;
        let version = r.take(4)?;
        let inputs = r.count()?;
        if inputs == 0 || inputs > 16 || index >= inputs {
            return Err(UNREADABLE);
        }
        let (mut prevouts, mut sequences) = (Sha256::new(), Sha256::new());
        for _ in 0..inputs {
            prevouts.update(r.take(36)?);
            if r.count()? != 0 {
                return Err(UNREADABLE); // an input script: not a Taproot key spend
            }
            sequences.update(r.take(4)?);
        }
        let count = r.count()?;
        if count == 0 || count > 16 {
            return Err(UNREADABLE);
        }
        let mut all_outputs = Sha256::new();
        let mut outputs = Vec::new();
        let mut paid: u64 = 0;
        for _ in 0..count {
            let value = r.u64()?;
            let len = r.count()?;
            let script = r.take(len)?;
            all_outputs.update(value.to_le_bytes());
            all_outputs.update(compact(len));
            all_outputs.update(script);
            paid = paid.checked_add(value).ok_or(UNREADABLE)?;
            outputs.push(Output { value, script: script.to_vec() });
        }
        let locktime = r.take(4)?;
        let (mut amounts, mut scripts) = (Sha256::new(), Sha256::new());
        let mut spent: u64 = 0;
        for _ in 0..inputs {
            let value = r.u64()?;
            let len = r.count()?;
            amounts.update(value.to_le_bytes());
            scripts.update(compact(len));
            scripts.update(r.take(len)?);
            spent = spent.checked_add(value).ok_or(UNREADABLE)?;
        }
        if !r.0.is_empty() {
            return Err(UNREADABLE);
        }
        let fee = spent.checked_sub(paid).ok_or("the payment pays out more than it spends")?;
        let tag = Sha256::digest(b"TapSighash");
        let mut h = Sha256::new();
        h.update(tag);
        h.update(tag);
        h.update([0u8, 0u8]); // epoch; hash type: everything
        h.update(version);
        h.update(locktime);
        h.update(prevouts.finalize());
        h.update(amounts.finalize());
        h.update(scripts.finalize());
        h.update(sequences.finalize());
        h.update(all_outputs.finalize());
        h.update([0u8]); // key path, no annex
        h.update((index as u32).to_le_bytes());
        Ok(Payment { sighash: h.finalize().into(), outputs, fee })
    }

    /// The test-network address ("tb1...") a script pays to: witness version 0
    /// (BIP-173) or 1 (BIP-350). None for any other script.
    pub fn address(script: &[u8]) -> Option<String> {
        let (version, program) = match script {
            [0x00, 0x14, p @ ..] if p.len() == 20 => (0u8, p),
            [0x00, 0x20, p @ ..] if p.len() == 32 => (0u8, p),
            [0x51, 0x20, p @ ..] if p.len() == 32 => (1u8, p),
            _ => return None,
        };
        let mut data = vec![version];
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in program {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                data.push(((acc >> bits) & 31) as u8);
            }
        }
        if bits > 0 {
            data.push(((acc << (5 - bits)) & 31) as u8);
        }
        const HRP: &[u8] = b"tb";
        let mut values: Vec<u8> = HRP.iter().map(|c| c >> 5).collect();
        values.push(0);
        values.extend(HRP.iter().map(|c| c & 31));
        values.extend(&data);
        values.extend([0u8; 6]);
        let mut chk: u32 = 1;
        for v in values {
            let top = chk >> 25;
            chk = ((chk & 0x1ff_ffff) << 5) ^ v as u32;
            for (i, g) in [0x3b6a57b2u32, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].iter().enumerate() {
                if (top >> i) & 1 == 1 {
                    chk ^= g;
                }
            }
        }
        chk ^= if version == 0 { 1 } else { 0x2bc830a3 };
        const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let mut out = String::from("tb1");
        out.extend(data.iter().map(|&d| CHARSET[d as usize] as char));
        out.extend((0..6).map(|i| CHARSET[((chk >> (5 * (5 - i))) & 31) as usize] as char));
        Some(out)
    }

    /// The bytes of a note output (`OP_RETURN` and one push), if this is one.
    pub fn note(script: &[u8]) -> Option<&[u8]> {
        match script {
            [0x6a, len, data @ ..] if *len as usize == data.len() && *len <= 75 => Some(data),
            [0x6a, 0x4c, len, data @ ..] if *len as usize == data.len() => Some(data),
            _ => None,
        }
    }
}

/// The screen for a Bitcoin payment: every output, and the fee. A payment that
/// doesn't fit, or has an output the board can't name, is refused rather than
/// shown in part. `own` is the script of this key's own address, and `next` that of the board's
/// next key, if it holds one and this is not it.
fn payment_lines(
    p: &bitcoin::Payment,
    own: &[u8],
    next: Option<&[u8]>,
    prompt: &str,
    rows: usize,
) -> Result<Vec<ScreenLine>, &'static str> {
    let mut lines = wrap(YELLOW, "SEND TEST BITCOIN", COLS);
    for o in &p.outputs {
        if o.script == own {
            lines.extend(wrap(WHITE, &format!("{} sat back here", o.value), COLS));
        } else if next == Some(&o.script[..]) {
            // the board knows this address without being told: it is its own next key's
            lines.extend(wrap(WHITE, &format!("{} sat to", o.value), COLS));
            lines.extend(wrap(CYAN, "this board's next   key", COLS));
        } else if let Some(note) = bitcoin::note(&o.script) {
            if o.value != 0 {
                return Err("a note output that also holds coins");
            }
            let text: String = if note.iter().all(|b| (b' '..=b'~').contains(b)) {
                format!("Note: {}", String::from_utf8_lossy(note))
            } else {
                format!("Note: {} bytes, not text", note.len())
            };
            // a note is for reading, not for paying: two lines of it, cut with ".."
            let all: Vec<char> = text.chars().collect();
            let cut: String = if all.len() > 2 * COLS {
                all[..2 * COLS - 2].iter().chain(['.', '.'].iter()).collect()
            } else {
                text
            };
            lines.extend(wrap(GREY, &cut, COLS));
        } else {
            let to = bitcoin::address(&o.script).ok_or("an output this board can't name")?;
            lines.extend(wrap(WHITE, &format!("{} sat to", o.value), COLS));
            lines.extend(wrap(CYAN, &to, COLS));
        }
    }
    lines.extend(wrap(ORANGE, &format!("Fee {} sat", p.fee), COLS));
    lines.extend(wrap(GREEN, prompt, COLS));
    if lines.len() > rows {
        return Err("the payment does not fit the screen");
    }
    Ok(lines)
}

/// The words of a Nostr note, from what its id is the SHA-256 of (NIP-01):
/// `[0,"<account>",<time>,1,[],"<content>"]`. Only a plain note (kind 1, no
/// tags) of this board's own key is read; anything else is an error, so that
/// what can't be shown is not signed.
fn note_text(shown: &[u8], account: &[u8]) -> Result<String, &'static str> {
    let text = core::str::from_utf8(shown).map_err(|_| "what is shown is not text")?;
    let rest = text.strip_prefix(&format!("[0,\"{}\",", hex(account))).ok_or("not a note of this board's key")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > 12 {
        return Err("not a Nostr note");
    }
    let body = rest[digits..]
        .strip_prefix(",1,[],\"")
        .and_then(|r| r.strip_suffix("\"]"))
        .ok_or("only a plain note can be shown: kind 1, no tags")?;
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            // an unescaped quote would end the content early: this is not one note
            '"' => return Err("not a Nostr note"),
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('n' | 'r' | 't' | 'b' | 'f') => out.push(' '),
                Some('u') => {
                    if chars.by_ref().take(4).filter(char::is_ascii_hexdigit).count() != 4 {
                        return Err("not a Nostr note");
                    }
                    out.push('?')
                }
                _ => return Err("not a Nostr note"),
            },
            c if (' '..='~').contains(&c) => out.push(c),
            // the screen has no letters beyond ASCII: shown as "?", and never hidden
            _ => out.push('?'),
        }
    }
    Ok(out)
}

/// The screen for a Nostr note: its words, cut if they don't fit, and that says so.
fn note_lines(words: &str, share: u8, prompt: &str, rows: usize) -> Vec<ScreenLine> {
    let mut lines = wrap(YELLOW, "POST PUBLIC NOTE", COLS);
    lines.extend(wrap(GREY, &format!("Nostr, share {share}"), COLS));
    let mut body = wrap(WHITE, words, COLS);
    let room = rows - 4;
    if body.len() > room {
        body.truncate(room);
        lines.extend(body);
        lines.extend(wrap(ORANGE, &format!("...of {} letters", words.chars().count()), COLS));
    } else {
        lines.extend(body);
    }
    lines.extend(wrap(GREEN, prompt, COLS));
    lines
}

/// The screen between requests: a heading, what this is, and a line or two more.
fn face(head: &str, colour: u16, more: &str) -> Vec<ScreenLine> {
    let mut lines = wrap(colour, head, COLS);
    lines.push((WHITE, String::new()));
    lines.extend(wrap(WHITE, "Seedless MPC signer", COLS));
    lines.extend(wrap(GREY, &format!("version {}", crate::VERSION), COLS));
    if !more.is_empty() {
        lines.push((WHITE, String::new()));
        lines.extend(wrap(CYAN, more, COLS));
    }
    lines.truncate(ROWS);
    lines
}

/// What just happened: on the screen and the light for a few seconds, then both are at rest again.
fn status(confirm: &mut dyn Confirm, head: &str, colour: u16, more: &str) {
    confirm.show(&face(head, colour, more)).ok();
    confirm.light(if colour == RED { LIGHT_RED } else { LIGHT_GREEN });
    confirm.rest_after(LIGHT_NEWS);
}

/// What this board holds, for the screen. This is also what the board goes back to after a request.
pub fn ready(slots: &mut dyn Slots, confirm: &mut dyn Confirm) {
    let more = match load(slots, Which::Current) {
        Some((key, group, check)) => {
            let share = key.identifier().serialize().last().copied().unwrap_or(0);
            let holds = format!("Share {share} of {}", group.verifying_shares().len());
            // each part on a line of its own
            let mut more = format!("{holds:<COLS$}{:<COLS$}{:<COLS$}", "Setup check:", hex(&check));
            if load(slots, Which::Next).is_some() {
                more.push_str("Next key stored");
            }
            more.trim_end().to_string()
        }
        None => "No key share yet".into(),
    };
    let lines = face("READY", GREEN, &more);
    confirm.rest_is(&lines, LIGHT_BLUE);
    confirm.show(&lines).ok();
    confirm.light(LIGHT_BLUE);
}

/// Ask the person holding the board. What is asked goes on the screen first, in
/// full: if it can't be shown, nothing is asked.
fn touch(confirm: &mut dyn Confirm, what: &str, lines: &[ScreenLine]) -> Result<(), Failure> {
    let (how, secs) = (confirm.how(), confirm.timeout().as_secs());
    confirm.show(lines).map_err(|why| (ErrorCode::NotReady, format!("can't show the request: {why}")))?;
    log::info!("{what}: {how} within {secs} s to approve");
    confirm.light(LIGHT_AMBER);
    match confirm.confirm() {
        Decision::Approved => Ok(()),
        Decision::TimedOut(seen) => {
            status(confirm, "NOT APPROVED", RED, "");
            Err((ErrorCode::UserRejected, format!("not approved: {how} within {secs} s ({seen})")))
        }
        Decision::Refused => {
            status(confirm, "REFUSED", RED, "");
            Err((ErrorCode::UserRejected, "refused on the board".to_string()))
        }
        Decision::Unavailable(why) => {
            status(confirm, "TOUCH PAD FAILED", RED, "");
            Err((ErrorCode::NotReady, format!("can't ask for approval: {why}")))
        }
    }
}

impl Default for Mpc {
    fn default() -> Self { Mpc { keygen: Keygen::Idle, signing: None } }
}

impl Mpc {
    /// Answer one request; the reply is a custom-CBOR message.
    pub fn request(&mut self, req: &MpcRequest, slots: &mut dyn Slots, confirm: &mut dyn Confirm) -> Vec<u8> {
        match self.answer(req, slots, confirm) {
            Ok(reply) => reply,
            Err((code, why)) => {
                log::info!("mpc command {}: {why}", req.command);
                protocol::error_response(code, &why)
            }
        }
    }

    fn answer(
        &mut self,
        req: &MpcRequest,
        slots: &mut dyn Slots,
        confirm: &mut dyn Confirm,
    ) -> Result<Vec<u8>, Failure> {
        let which = if req.next { Which::Next } else { Which::Current };
        match req.command {
            protocol::CMD_MPC_STATUS => Ok(match load(slots, which) {
                Some((key, group, check)) => {
                    let id = key.identifier().serialize();
                    let text = format!(
                        "holds {} {} of {}, setup check {}",
                        if req.next { "next share" } else { "share" },
                        id.last().copied().unwrap_or(0),
                        group.verifying_shares().len(),
                        hex(&check)
                    );
                    let public = group.verifying_key().serialize().map_err(internal("group key"))?;
                    protocol::text_and_bytes_response(&text, &public)
                }
                None => protocol::message_response(if req.next { "holds no next share" } else { "holds no share" }),
            }),

            // ---- key generation, three steps, no dealer
            protocol::CMD_MPC_KEYGEN_1 => {
                let total = match req.total {
                    None => 2,
                    Some(n) if (2..=MAX_PARTIES as u64).contains(&n) => n as u8,
                    Some(_) => return Err(invalid("a key is split between 2 or 3 parties")),
                };
                let me = match req.id {
                    Some(n) if n >= 1 && n <= total as u64 => n as u8,
                    _ => return Err(invalid("the party number is 1 up to the number of parties")),
                };
                let (secret, package) =
                    dkg::part1(ident(me)?, total as u16, 2, OsRng).map_err(internal("keygen step 1"))?;
                let channel = Channel::new();
                let mut published = channel.public.to_vec();
                published.extend_from_slice(&package.serialize().map_err(internal("package"))?);
                self.keygen = Keygen::One { me, total, secret, channel, published: published.clone() };
                Ok(protocol::bytes_response(&published))
            }
            protocol::CMD_MPC_KEYGEN_2 => {
                let Keygen::One { me, total, secret, channel, published: mine } =
                    core::mem::replace(&mut self.keygen, Keygen::Idle)
                else {
                    return Err(invalid("keygen step 1 comes first"));
                };
                let mut peers = BTreeMap::new();
                let mut published = BTreeMap::from([(me, mine)]);
                for (id, body) in from_others(&req.parts, me, total)? {
                    if body.len() <= KEY_LEN {
                        return Err(invalid("a party's step 1 is too short"));
                    }
                    let package =
                        dkg::round1::Package::deserialize(&body[KEY_LEN..]).map_err(bad("a party's step 1"))?;
                    peers.insert(ident(id)?, package);
                    published.insert(id, body.to_vec());
                }
                let (secret, out) = dkg::part2(secret, &peers).map_err(bad("keygen step 2"))?;
                let mut sealed = Vec::new();
                for (&id, theirs) in published.iter().filter(|(&id, _)| id != me) {
                    let package = out.get(&ident(id)?).ok_or((ErrorCode::Internal, "a package is missing".into()))?;
                    let key = channel.key(&theirs[..KEY_LEN], me, id)?;
                    let mut part = vec![id];
                    part.extend_from_slice(&seal(&key, &package.serialize().map_err(internal("package"))?)?);
                    sealed.push(part);
                }
                self.keygen = Keygen::Two { me, total, secret, channel, peers, published };
                Ok(protocol::parts_response(&sealed))
            }
            protocol::CMD_MPC_KEYGEN_3 => {
                if req.next && load(slots, Which::Current).is_none() {
                    return Err(invalid("a next key is for a board that holds a key: create a key first"));
                }
                let Keygen::Two { me, total, secret, channel, peers, published } =
                    core::mem::replace(&mut self.keygen, Keygen::Idle)
                else {
                    return Err(invalid("keygen step 2 comes first"));
                };
                let mut theirs = BTreeMap::new();
                for (id, sealed) in from_others(&req.parts, me, total)? {
                    let key = channel.key(&published[&id][..KEY_LEN], id, me)?;
                    let package =
                        dkg::round2::Package::deserialize(&open(&key, sealed)?).map_err(bad("a party's step 2"))?;
                    theirs.insert(ident(id)?, package);
                }
                let (key, group) = dkg::part3(&secret, &peers, &theirs).map_err(bad("keygen step 3"))?;
                let public = group.verifying_key().serialize().map_err(internal("group key"))?;
                let check = setup_check(&public, total, &published);
                // storing replaces any share this board held, or adds a next one: that takes a touch
                let mut lines = wrap(YELLOW, if req.next { "STORE NEXT KEY SHARE" } else { "STORE NEW KEY SHARE" }, COLS);
                lines.extend(wrap(WHITE, &format!("Share {} of {total}", key.identifier().serialize().last().copied().unwrap_or(0)), COLS));
                if req.next {
                    lines.extend(wrap(ORANGE, "Keeps the share in  use now", COLS));
                } else {
                    lines.extend(wrap(ORANGE, "Replaces any share  on this board", COLS));
                }
                lines.extend(wrap(GREY, "Setup check:", COLS));
                lines.extend(wrap(CYAN, &hex(&check), COLS));
                lines.extend(wrap(GREEN, confirm.prompt(), COLS));
                touch(confirm, "store a new key share", &lines)?;
                save(slots, which, &key, &group, &check)?;
                if !req.next {
                    // a next key was made beside the key that is now replaced: it goes too
                    let next = area(slots, Which::Next);
                    if !erase(slots, next) {
                        return Err((ErrorCode::Internal, "can't erase the next share".into()));
                    }
                }
                self.signing = None;
                log::info!("new key share stored");
                ready(slots, confirm);
                Ok(protocol::text_and_bytes_response(&format!("setup check {}", hex(&check)), &public))
            }

            // ---- one signature, two steps
            protocol::CMD_MPC_SIGN_1 => {
                if req.data.is_empty() || req.data.len() > MAX_MESSAGE {
                    return Err(invalid("a message of 1 to 4096 bytes"));
                }
                let (key, group) = stored(slots, which)?;
                self.signing = None;
                let share = key.identifier().serialize().last().copied().unwrap_or(0);
                // a request for the next key says so on a line of its own
                let rows = confirm.rows() - usize::from(req.next);
                let mut lines = if req.shown.is_empty() {
                    sign_lines(&req.data, share, confirm.prompt(), rows)
                } else if req.shown.starts_with(b"btc1") {
                    // a Bitcoin payment: the board works the message out again from the transaction
                    let payment = bitcoin::read(&req.shown).map_err(invalid)?;
                    if payment.sighash[..] != req.data[..] {
                        return Err(invalid("what would be shown is not what would be signed"));
                    }
                    let own = own_script(&group)?;
                    // a payment from the key in use to the board's next key is named as that
                    let next = match which {
                        Which::Current => match load(slots, Which::Next) {
                            Some((_, next, _)) => Some(own_script(&next)?),
                            None => None,
                        },
                        Which::Next => None,
                    };
                    payment_lines(&payment, &own, next.as_deref(), confirm.prompt(), rows).map_err(invalid)?
                } else {
                    // a Nostr note: the message is the SHA-256 of what is shown
                    if Sha256::digest(&req.shown)[..] != req.data[..] {
                        return Err(invalid("what would be shown is not what would be signed"));
                    }
                    let public = group.verifying_key().serialize().map_err(internal("group key"))?;
                    let words = note_text(&req.shown, &public[1..]).map_err(invalid)?;
                    note_lines(&words, share, confirm.prompt(), rows)
                };
                if req.next {
                    // said under the heading: this is not the key the board's coins are on
                    lines.insert(1, (ORANGE, "With the NEXT key".to_string()));
                }
                touch(confirm, "sign with this board's share", &lines)?;
                status(confirm, "APPROVED", GREEN, "Waiting for the     other signer");
                let (nonces, commitments) = frost::round1::commit(key.signing_share(), &mut OsRng);
                self.signing = Some((req.data.clone(), nonces, which));
                Ok(protocol::bytes_response(&commitments.serialize().map_err(internal("commitments"))?))
            }
            protocol::CMD_MPC_SIGN_2 => {
                // taken, not borrowed: the nonce is gone whatever happens next
                let (message, nonces, touched) = self.signing.take().ok_or(invalid("sign step 1 comes first"))?;
                if touched != which {
                    return Err(invalid("that is not the key this board was touched for"));
                }
                let package = frost::SigningPackage::deserialize(&req.data).map_err(bad("signing package"))?;
                if package.message() != &message {
                    return Err(invalid("that is not the message this board was touched for"));
                }
                let (key, _) = stored(slots, which)?;
                let share = if req.taproot {
                    frost::round2::sign_with_tweak(&package, &nonces, &key, None)
                } else {
                    frost::round2::sign(&package, &nonces, &key)
                }
                .map_err(bad("sign step 2"))?;
                log::info!("signed with this board's share");
                status(confirm, "SIGNED", GREEN, if req.taproot { "For the Bitcoin     address of this key" } else { "" });
                Ok(protocol::bytes_response(&share.serialize()))
            }

            // ---- public arithmetic, for a host that has none: no secret is used
            protocol::CMD_MPC_PACKAGE => {
                let parts = numbered(&req.parts, MAX_PARTIES)?;
                if req.data.is_empty() || req.data.len() > MAX_MESSAGE || parts.len() < 2 {
                    return Err(invalid("a message, and the commitments of the parties that sign"));
                }
                let mut commitments = BTreeMap::new();
                for (id, part) in parts {
                    let c = frost::round1::SigningCommitments::deserialize(part).map_err(bad("commitments"))?;
                    commitments.insert(ident(id)?, c);
                }
                let package = frost::SigningPackage::new(commitments, &req.data);
                Ok(protocol::bytes_response(&package.serialize().map_err(internal("package"))?))
            }
            protocol::CMD_MPC_COMBINE => {
                let parts = numbered(&req.parts, MAX_PARTIES)?;
                if parts.len() < 2 {
                    return Err(invalid("the signature shares of the parties that signed"));
                }
                let package = frost::SigningPackage::deserialize(&req.data).map_err(bad("signing package"))?;
                let mut shares = BTreeMap::new();
                for (id, part) in parts {
                    let s = frost::round2::SignatureShare::deserialize(part).map_err(bad("signature share"))?;
                    shares.insert(ident(id)?, s);
                }
                let (_, group) = stored(slots, which)?;
                // the key the signature is for: the shared key, or its Taproot output key
                let group = if req.taproot { group.tweak::<&[u8]>(None) } else { group };
                let signature = frost::aggregate(&package, &shares, &group).map_err(bad("combining the shares"))?;
                group
                    .verifying_key()
                    .verify(package.message(), &signature)
                    .map_err(internal("the combined signature does not verify"))?;
                Ok(protocol::bytes_response(&signature.serialize().map_err(internal("signature"))?))
            }

            // ---- the next key becomes the key in use, and the old share is erased
            protocol::CMD_MPC_USE_NEXT => {
                let (key, group, check) = load(slots, Which::Next)
                    .ok_or((ErrorCode::NotReady, "this board holds no share of a next key".to_string()))?;
                let public = group.verifying_key().serialize().map_err(internal("group key"))?;
                let share = key.identifier().serialize().last().copied().unwrap_or(0);
                let mut lines = wrap(YELLOW, "USE THE NEXT KEY", COLS);
                lines.extend(wrap(WHITE, &format!("Share {share} of {}", group.verifying_shares().len()), COLS));
                lines.extend(wrap(ORANGE, "Erases the share in use now, for good", COLS));
                lines.extend(wrap(GREY, "Next setup check:", COLS));
                lines.extend(wrap(CYAN, &hex(&check), COLS));
                lines.extend(wrap(GREEN, confirm.prompt(), COLS));
                touch(confirm, "use the next key and erase the old share", &lines)?;
                let old = area(slots, Which::Current);
                let mut which_now = [0u8; 32];
                which_now[..8].copy_from_slice(WHICH_MAGIC);
                which_now[8] = if second_in_use(slots) { 0 } else { 1 };
                // one write changes keys: before it the old key is in use, after it the new one
                if !slots.write(WHICH_SLOT, &which_now) {
                    return Err((ErrorCode::Internal, "can't change keys".into()));
                }
                match load(slots, Which::Current) {
                    Some((now, _, _)) if now.serialize().ok() == key.serialize().ok() => {}
                    _ => return Err((ErrorCode::Internal, "the next share doesn't read back as the one in use".into())),
                }
                self.signing = None;
                if !erase(slots, old) {
                    return Err((ErrorCode::Internal, "the key was changed, but the old share is still on the board".into()));
                }
                log::info!("the next key is in use; the old share is erased");
                ready(slots, confirm);
                Ok(protocol::text_and_bytes_response(&format!("setup check {}", hex(&check)), &public))
            }
            _ => Err((ErrorCode::Unsupported, String::new())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ciborium::value::Value;

    use super::*;

    #[derive(Default)]
    struct Mem(Vec<Slot>);

    impl Slots for Mem {
        fn read(&mut self, i: usize) -> Option<Slot> { Some(self.0.get(i).copied().unwrap_or([0; 32])) }

        fn write(&mut self, i: usize, data: &Slot) -> bool {
            if self.0.len() <= i {
                self.0.resize(i + 1, [0; 32]);
            }
            self.0[i] = *data;
            true
        }
    }

    /// Approves or not, and counts how often it was asked.
    struct Finger {
        touches: bool,
        asked: u32,
        /// Every line that was put on the screen.
        screen: Vec<String>,
        /// Every colour the status light was set to.
        lights: Vec<(u8, u8, u8)>,
        /// What the board was told its rest is: the heading and the light's colour.
        rest: Option<(String, (u8, u8, u8))>,
        /// Each time it was told to go back to rest, and after how long.
        rests: Vec<std::time::Duration>,
    }

    impl Confirm for Finger {
        fn how(&self) -> &'static str { "test" }

        fn light(&mut self, rgb: (u8, u8, u8)) { self.lights.push(rgb); }

        fn rest_is(&mut self, lines: &[(u16, String)], rgb: (u8, u8, u8)) {
            self.rest = Some((lines[0].1.clone(), rgb));
        }

        fn rest_after(&mut self, after: std::time::Duration) { self.rests.push(after); }

        fn show(&mut self, lines: &[(u16, String)]) -> Result<(), String> {
            self.screen.extend(lines.iter().map(|(_, text)| text.clone()));
            Ok(())
        }

        fn timeout(&self) -> Duration { Duration::from_secs(0) }

        fn confirm(&mut self) -> Decision {
            self.asked += 1;
            if self.touches { Decision::Approved } else { Decision::TimedOut("no finger".into()) }
        }

        fn probe(&mut self) -> String { String::new() }
    }

    struct Reply {
        status: u64,
        text: String,
        bytes: Vec<u8>,
        parts: Vec<Vec<u8>>,
    }

    struct Board {
        mpc: Mpc,
        slots: Mem,
        finger: Finger,
        /// Ask for Taproot signatures.
        taproot: bool,
        /// Sent with the next request as what is to be shown.
        shown: Vec<u8>,
        /// Ask for the board's next key.
        next: bool,
    }

    impl Board {
        fn new() -> Self {
            Board { mpc: Mpc::default(), slots: Mem::default(), finger: Finger { touches: true, asked: 0, screen: Vec::new(), lights: Vec::new(), rest: None, rests: Vec::new() }, taproot: false, shown: Vec::new(), next: false }
        }

        fn ask(&mut self, command: u64, id: Option<u64>, total: Option<u64>, data: &[u8], parts: &[Vec<u8>]) -> Reply {
            let req = MpcRequest { command, id, total, taproot: self.taproot, data: data.to_vec(), parts: parts.to_vec(), shown: core::mem::take(&mut self.shown), next: self.next };
            let reply = self.mpc.request(&req, &mut self.slots, &mut self.finger);
            let Value::Map(map) = ciborium::from_reader(&reply[..]).unwrap() else { panic!() };
            let field = |k: u64| map.iter().find(|(key, _)| key == &Value::Integer(k.into())).map(|(_, v)| v.clone());
            let status = match field(1) {
                Some(Value::Integer(i)) => u64::try_from(i).unwrap(),
                _ => panic!(),
            };
            let text = match field(6) {
                Some(Value::Text(t)) => t,
                _ => String::new(),
            };
            let bytes = match field(8) {
                Some(Value::Bytes(b)) => b,
                _ => Vec::new(),
            };
            let parts = match field(9) {
                Some(Value::Array(items)) => items.into_iter().map(|v| v.into_bytes().unwrap()).collect(),
                _ => Vec::new(),
            };
            Reply { status, text, bytes, parts }
        }

        fn ok(&mut self, command: u64, data: &[u8], parts: &[Vec<u8>]) -> Reply {
            let reply = self.ask(command, None, None, data, parts);
            assert_eq!(reply.status, 0, "command {command}: {}", reply.text);
            reply
        }
    }

    use protocol::{
        CMD_MPC_COMBINE as COMBINE, CMD_MPC_KEYGEN_1 as K1, CMD_MPC_KEYGEN_2 as K2, CMD_MPC_KEYGEN_3 as K3,
        CMD_MPC_PACKAGE as PACKAGE, CMD_MPC_SIGN_1 as S1, CMD_MPC_SIGN_2 as S2, CMD_MPC_STATUS as STATUS,
        CMD_MPC_USE_NEXT as USE_NEXT,
    };

    fn tag(id: usize, body: &[u8]) -> Vec<u8> {
        let mut part = vec![id as u8 + 1];
        part.extend_from_slice(body);
        part
    }

    /// The first two steps of a key generation between `n` boards: what each
    /// published, and the sealed parts each made for the others.
    fn begin(n: usize) -> (Vec<Board>, Vec<Vec<u8>>, Vec<Vec<Vec<u8>>>) {
        let mut boards: Vec<Board> = (0..n).map(|_| Board::new()).collect();
        let published: Vec<Vec<u8>> = (0..n)
            .map(|i| {
                let r = boards[i].ask(K1, Some(i as u64 + 1), Some(n as u64), &[], &[]);
                assert_eq!(r.status, 0);
                r.bytes
            })
            .collect();
        let sealed = (0..n)
            .map(|i| {
                let others: Vec<_> = (0..n).filter(|&j| j != i).map(|j| tag(j, &published[j])).collect();
                boards[i].ok(K2, &[], &others).parts
            })
            .collect();
        (boards, published, sealed)
    }

    /// What the host hands board `to` in the last step: each other board's sealed part for it.
    fn deliveries(sealed: &[Vec<Vec<u8>>], to: usize) -> Vec<Vec<u8>> {
        (0..sealed.len())
            .filter(|&from| from != to)
            .map(|from| {
                let part = sealed[from].iter().find(|p| p[0] == to as u8 + 1).unwrap();
                tag(from, &part[1..])
            })
            .collect()
    }

    /// `n` boards with a key generated between them; the group's public key.
    fn group(n: usize) -> (Vec<Board>, Vec<u8>) {
        let (mut boards, _, sealed) = begin(n);
        let keys: Vec<_> = (0..n).map(|i| boards[i].ok(K3, &[], &deliveries(&sealed, i)).bytes).collect();
        assert!(keys.iter().all(|k| k == &keys[0]), "every board holds the same group key");
        (boards, keys[0].clone())
    }

    fn sign(boards: &mut [Board], a: usize, b: usize, message: &[u8]) -> Vec<u8> {
        let ca = tag(a, &boards[a].ok(S1, message, &[]).bytes);
        let cb = tag(b, &boards[b].ok(S1, message, &[]).bytes);
        let package = boards[a].ok(PACKAGE, message, &[ca, cb]).bytes;
        let sa = tag(a, &boards[a].ok(S2, &package, &[]).bytes);
        let sb = tag(b, &boards[b].ok(S2, &package, &[]).bytes);
        boards[b].ok(COMBINE, &package, &[sa, sb]).bytes
    }

    /// A second key between boards that hold one: stored as each board's next key.
    fn next_key(boards: &mut [Board]) -> Vec<u8> {
        let n = boards.len();
        let published: Vec<Vec<u8>> =
            (0..n).map(|i| boards[i].ask(K1, Some(i as u64 + 1), Some(n as u64), &[], &[]).bytes).collect();
        let sealed: Vec<Vec<Vec<u8>>> = (0..n)
            .map(|i| {
                let others: Vec<_> = (0..n).filter(|&j| j != i).map(|j| tag(j, &published[j])).collect();
                boards[i].ok(K2, &[], &others).parts
            })
            .collect();
        let keys: Vec<_> = (0..n)
            .map(|i| {
                boards[i].next = true;
                let key = boards[i].ok(K3, &[], &deliveries(&sealed, i)).bytes;
                boards[i].next = false;
                key
            })
            .collect();
        assert!(keys.iter().all(|k| k == &keys[0]));
        keys[0].clone()
    }

    /// Ask every board for its next key, or for the one in use.
    fn use_next(boards: &mut [Board], next: bool) {
        boards.iter_mut().for_each(|b| b.next = next);
    }

    /// The slots of the area that starts at `base`, as one run of bytes.
    fn area_bytes(board: &Board, base: usize) -> Vec<u8> {
        (base..base + AREA).flat_map(|i| board.slots.0.get(i).copied().unwrap_or([0; 32])).collect()
    }

    #[test]
    fn a_board_holds_a_next_key_beside_the_one_in_use() {
        let (mut boards, old) = group(2);
        let new = next_key(&mut boards);
        assert_ne!(old, new);
        assert!(boards[0].finger.screen.iter().any(|l| l == "STORE NEXT KEY SHARE"));
        // the key in use is still the old one, and still signs
        let status = boards[0].ok(STATUS, &[], &[]);
        assert_eq!(status.bytes, old);
        assert!(status.text.starts_with("holds share 1 of 2, setup check "), "{}", status.text);
        let signature = sign(&mut boards, 0, 1, b"with the key in use");
        assert!(valid(&old, b"with the key in use", &signature));
        // the screen at rest says there is a next key
        let board = &mut boards[0];
        board.finger.screen.clear();
        ready(&mut board.slots, &mut board.finger);
        assert_eq!(board.finger.screen[5].trim_end(), "Share 1 of 2");
        assert_eq!(board.finger.screen[6].trim_end(), "Setup check:");
        assert_eq!(board.finger.screen[7].trim_end().len(), 16);
        assert_eq!(board.finger.screen[8], "Next key stored");
        // the next key is asked for by name: it signs too, and the screen says which key it is
        use_next(&mut boards, true);
        let status = boards[0].ok(STATUS, &[], &[]);
        assert_eq!(status.bytes, new);
        assert!(status.text.starts_with("holds next share 1 of 2, setup check "), "{}", status.text);
        boards[0].finger.screen.clear();
        let signature = sign(&mut boards, 0, 1, b"with the next key");
        assert!(valid(&new, b"with the next key", &signature));
        assert!(!valid(&old, b"with the next key", &signature));
        assert_eq!(boards[0].finger.screen[..2], ["SIGN WITH SHARE 1", "With the NEXT key"]);
    }

    #[test]
    fn a_board_touched_for_one_key_does_not_sign_with_the_other() {
        let (mut boards, _) = group(2);
        next_key(&mut boards);
        let ca = tag(0, &boards[0].ok(S1, b"hello", &[]).bytes);
        let cb = tag(1, &boards[1].ok(S1, b"hello", &[]).bytes);
        let package = boards[0].ok(PACKAGE, b"hello", &[ca, cb]).bytes;
        boards[0].next = true;
        let r = boards[0].ask(S2, None, None, &package, &[]);
        assert_ne!(r.status, 0);
        assert!(r.text.contains("not the key this board was touched for"), "{}", r.text);
        // and the nonce is gone: the same request for the right key is refused too
        boards[0].next = false;
        assert_ne!(boards[0].ask(S2, None, None, &package, &[]).status, 0);
    }

    #[test]
    fn the_next_key_is_put_in_use_and_the_old_share_erased() {
        let (mut boards, old) = group(2);
        let new = next_key(&mut boards);
        let old_share = area_bytes(&boards[0], FIRST_SLOT);
        assert!(old_share.iter().any(|&b| b != 0));

        // not approved: nothing changes
        boards[0].finger.touches = false;
        assert_ne!(boards[0].ask(USE_NEXT, None, None, &[], &[]).status, 0);
        boards[0].finger.touches = true;
        assert_eq!(boards[0].ok(STATUS, &[], &[]).bytes, old);
        assert_eq!(area_bytes(&boards[0], FIRST_SLOT), old_share);

        for board in boards.iter_mut() {
            board.finger.screen.clear();
            assert_eq!(board.ok(USE_NEXT, &[], &[]).bytes, new);
            assert_eq!(board.finger.screen[0], "USE THE NEXT KEY");
            assert_eq!(board.finger.screen[2..4], ["Erases the share in ", "use now, for good"]);
        }
        // the new key is the one in use, with no next key behind it; the old share is zeroes
        assert_eq!(boards[0].ok(STATUS, &[], &[]).bytes, new);
        assert!(area_bytes(&boards[0], FIRST_SLOT).iter().all(|&b| b == 0), "the old share is erased");
        use_next(&mut boards, true);
        let r = boards[0].ask(STATUS, None, None, &[], &[]);
        assert_eq!(r.text, "holds no next share");
        assert_ne!(boards[0].ask(S1, None, None, b"hello", &[]).status, 0);
        use_next(&mut boards, false);
        let signature = sign(&mut boards, 0, 1, b"after the change");
        assert!(valid(&new, b"after the change", &signature));
        assert!(!valid(&old, b"after the change", &signature));
        // nothing to put in use a second time
        assert_ne!(boards[0].ask(USE_NEXT, None, None, &[], &[]).status, 0);

        // and round again: the third key lands where the first was
        let third = next_key(&mut boards);
        let second_share = area_bytes(&boards[0], FIRST_SLOT + AREA);
        for board in boards.iter_mut() {
            board.ok(USE_NEXT, &[], &[]);
        }
        assert_eq!(boards[0].ok(STATUS, &[], &[]).bytes, third);
        assert!(second_share.iter().any(|&b| b != 0));
        assert!(area_bytes(&boards[0], FIRST_SLOT + AREA).iter().all(|&b| b == 0));
        let signature = sign(&mut boards, 1, 0, b"third key");
        assert!(valid(&third, b"third key", &signature));
    }

    #[test]
    fn a_next_key_needs_a_key_and_goes_with_it() {
        // a board with no key is not given a next one
        let (mut boards, _, sealed) = begin(2);
        boards[0].next = true;
        let r = boards[0].ask(K3, None, None, &[], &deliveries(&sealed, 0));
        assert_ne!(r.status, 0);
        assert!(r.text.contains("create a key first"), "{}", r.text);
        assert_ne!(boards[0].ask(USE_NEXT, None, None, &[], &[]).status, 0);

        // a new key made the old way replaces the key in use, and a next key made for that one goes too
        let (mut boards, _) = group(2);
        next_key(&mut boards);
        let published: Vec<Vec<u8>> = (0..2).map(|i| boards[i].ask(K1, Some(i as u64 + 1), Some(2), &[], &[]).bytes).collect();
        let sealed: Vec<Vec<Vec<u8>>> = (0..2).map(|i| boards[i].ok(K2, &[], &[tag(1 - i, &published[1 - i])]).parts).collect();
        let fresh = boards[0].ok(K3, &[], &deliveries(&sealed, 0)).bytes;
        assert_eq!(boards[0].ok(STATUS, &[], &[]).bytes, fresh);
        boards[0].next = true;
        assert_eq!(boards[0].ask(STATUS, None, None, &[], &[]).text, "holds no next share");
    }

    fn valid(group: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let key = frost::VerifyingKey::deserialize(group).unwrap();
        key.verify(message, &frost::Signature::deserialize(signature).unwrap()).is_ok()
    }

    #[test]
    fn two_boards_make_a_key_and_sign() {
        let (mut boards, group) = group(2);
        assert_eq!(group.len(), 33);
        let status = boards[0].ok(STATUS, &[], &[]);
        assert_eq!(status.bytes, group);
        assert!(status.text.starts_with("holds share 1 of 2, setup check "), "{}", status.text);
        let signature = sign(&mut boards, 0, 1, b"pay 1 to alice");
        assert_eq!(signature.len(), 64);
        assert!(valid(&group, b"pay 1 to alice", &signature));
        assert!(!valid(&group, b"pay 1 to mallory", &signature));
        // and again: a fresh nonce each time
        assert_ne!(sign(&mut boards, 0, 1, b"pay 1 to alice"), signature);
    }

    #[test]
    fn any_two_of_three_sign_for_the_same_key() {
        let (mut boards, group) = group(3);
        let checks: Vec<String> = (0..3).map(|i| boards[i].ok(STATUS, &[], &[]).text).collect();
        assert_eq!(checks[0], "holds share 1 of 3, setup check ".to_string() + &checks[0][32..]);
        assert_eq!(checks[1][..18], *"holds share 2 of 3");
        assert_eq!(checks[2][..18], *"holds share 3 of 3");
        assert!(checks.iter().all(|c| c[18..] == checks[0][18..]), "the setup checks agree: {checks:?}");
        for (a, b) in [(0, 1), (0, 2), (1, 2), (2, 0)] {
            let signature = sign(&mut boards, a, b, b"any two will do");
            assert!(valid(&group, b"any two will do", &signature), "boards {a} and {b}");
        }
    }

    /// The Taproot output key of `group`, worked out here from BIP-341 and not by the library:
    /// Q = P + H_TapTweak(x(P))·G, with P taken with even y.
    fn output_key(group: &[u8]) -> Vec<u8> {
        use k256::elliptic_curve::ops::Reduce;
        let mut even = group.to_vec();
        even[0] = 2;
        let p = k256::PublicKey::from_sec1_bytes(&even).unwrap().to_projective();
        let tag = Sha256::digest(b"TapTweak");
        let t = Sha256::new().chain_update(tag).chain_update(tag).chain_update(&even[1..]).finalize();
        let q = p + k256::ProjectivePoint::GENERATOR * <k256::Scalar as Reduce<k256::U256>>::reduce_bytes(&t);
        q.to_affine().to_encoded_point(true).as_bytes().to_vec()
    }

    #[test]
    fn a_taproot_signature_is_for_the_output_key() {
        let (mut boards, group) = group(3);
        let plain = sign(&mut boards, 0, 1, b"sighash");
        for b in boards.iter_mut() {
            b.taproot = true;
        }
        let q = output_key(&group);
        assert_ne!(q[1..], group[1..]);
        for (a, b) in [(0, 2), (1, 2)] {
            let signature = sign(&mut boards, a, b, b"sighash");
            assert!(valid(&q, b"sighash", &signature), "boards {a} and {b}");
            assert!(!valid(&group, b"sighash", &signature), "not a signature of the key itself");
        }
        assert!(!valid(&q, b"sighash", &plain));
        // the two kinds don't mix: one board signs plain, the other for the output key
        boards[0].taproot = false;
        let ca = tag(0, &boards[0].ok(S1, b"m", &[]).bytes);
        let cb = tag(1, &boards[1].ok(S1, b"m", &[]).bytes);
        let package = boards[0].ok(PACKAGE, b"m", &[ca, cb]).bytes;
        let sa = tag(0, &boards[0].ok(S2, &package, &[]).bytes);
        let sb = tag(1, &boards[1].ok(S2, &package, &[]).bytes);
        assert_ne!(boards[1].ask(COMBINE, None, None, &package, &[sa.clone(), sb.clone()]).status, 0);
        assert_ne!(boards[0].ask(COMBINE, None, None, &package, &[sa, sb]).status, 0);
    }

    #[test]
    fn a_board_shows_the_words_of_a_note_it_worked_out_itself() {
        let (mut boards, group) = group(2);
        let account = hex(&group[1..]);
        let note = format!("[0,\"{account}\",1765281434,1,[],\"Hello \\\"Dabao\\\" \u{e9}\"]");
        let id = Sha256::digest(note.as_bytes()).to_vec();

        // the words go on the screen before the touch, and the note is signed
        let before = boards[0].finger.asked;
        boards[0].finger.screen.clear();
        boards[0].shown = note.clone().into_bytes();
        boards[0].ok(S1, &id, &[]);
        assert_eq!(boards[0].finger.asked, before + 1);
        assert_eq!(note_text(note.as_bytes(), &group[1..]).unwrap(), "Hello \"Dabao\" ?");
        assert_eq!(boards[0].finger.screen[..4], ["POST PUBLIC NOTE", "Nostr, share 1", "Hello \"Dabao\" ?", "Approve"]);

        // other words than the ones signed: refused before any touch
        let asked = boards[0].finger.asked;
        boards[0].shown = note.replace("Hello", "Howdy").into_bytes();
        let r = boards[0].ask(S1, None, None, &id, &[]);
        assert_ne!(r.status, 0);
        assert!(r.text.contains("not what would be signed"), "{}", r.text);
        assert_eq!(boards[0].finger.asked, asked);

        // a note of another account, a note with tags, a quote that ends the words early: not shown, not signed
        let other = note.replace(&account, &"ab".repeat(32));
        let tagged = note.replace(",1,[],", ",1,[[\"p\",\"x\"]],");
        let early = format!("[0,\"{account}\",1765281434,1,[],\"a\",\"b\"]");
        for bad in [other, tagged, early] {
            boards[0].shown = bad.clone().into_bytes();
            let r = boards[0].ask(S1, None, None, &Sha256::digest(bad.as_bytes()), &[]);
            assert_ne!(r.status, 0, "{bad}");
            assert_eq!(boards[0].finger.asked, asked, "{bad}");
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Made with the page's own arithmetic (tools/web/btc.js), which the Bitcoin test network accepted.
    const PAYMENT: &str = "62746331000200000002b87f8a1490fe9c07ae49ce3c0e7911a3239a5d479c67a6dcc5294adf48cf029b0100000000fdffffff11111111111111111111111111111111111111111111111111111111111111110000000000fdffffff0300000000000000001f6a1d5369676e65642062792032206f66203320446162616f207368617265738813000000000000225120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c3c38000000000000225120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e8643300000000e225000000000000225120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e864331027000000000000225120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433";

    #[test]
    fn a_payment_is_read_as_the_page_reads_it() {
        let mut shown = unhex(PAYMENT);
        let p = bitcoin::read(&shown).unwrap();
        assert_eq!(hex(&p.sighash), "c614f4df9721a6b396a707f27e0654e47c42b05ae97c3655897229754c77973c");
        assert_eq!(p.fee, 9698 + 10000 - 5000 - 14396);
        shown[4] = 1; // the second input
        assert_eq!(hex(&bitcoin::read(&shown).unwrap().sighash), "8005f8b54d33779fa73dba7e47ba107fce011116dd9e8d262f253043104b190c");
        shown[4] = 2;
        assert!(bitcoin::read(&shown).is_err());

        // the address forms of BIP-350 and BIP-173
        let own = unhex("5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433");
        assert_eq!(bitcoin::address(&own).unwrap(), "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c");
        assert_eq!(
            bitcoin::address(&unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6")).unwrap(),
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        );
        assert!(bitcoin::address(&unhex("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")).is_none());

        // a note, a payment to someone else and the change: one line too many, so refused whole
        assert_eq!(payment_lines(&p, &own, None, "Touch pad to approve", ROWS).unwrap_err(), "the payment does not fit the screen");
        let text = |p: &bitcoin::Payment| -> Vec<String> {
            payment_lines(p, &own, None, "Touch pad to approve", ROWS).unwrap().into_iter().map(|(_, t)| t).collect()
        };
        // what the page sends today: a note, and the rest back to the key's own address
        let mut mine = bitcoin::read(&unhex(PAYMENT)).unwrap();
        mine.outputs.remove(1);
        assert_eq!(text(&mine), [
            "SEND TEST BITCOIN",
            "Note: Signed by 2 of",
            " 3 Dabao shares",
            "14396 sat back here",
            "Fee 302 sat",
            "Touch pad to approve",
        ]);
        // a payment to someone else, with change
        let mut theirs = bitcoin::read(&unhex(PAYMENT)).unwrap();
        theirs.outputs.remove(0);
        assert_eq!(text(&theirs), [
            "SEND TEST BITCOIN",
            "5000 sat to",
            "tb1p5cyxnuxmeuwuvkwf",
            "em96lqzszd02n6xdcjrs",
            "20cac6yqjjwudpxqp3mv",
            "zv",
            "14396 sat back here",
            "Fee 302 sat",
            "Touch pad to approve",
        ]);
        // an output that is neither an address this board can write nor a note: refused
        theirs.outputs[0].script = unhex("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac");
        assert!(payment_lines(&theirs, &own, None, "Touch", ROWS).is_err());
        // a payment to the board's own next key is named, not spelled out
        let moved = bitcoin::read(&unhex(PAYMENT)).unwrap();
        let next = moved.outputs[1].script.clone();
        let lines: Vec<String> =
            payment_lines(&moved, &own, Some(&next), "Approve", ROWS).unwrap().into_iter().map(|(_, t)| t).collect();
        assert_eq!(lines[3..6], ["5000 sat to", "this board's next   ", "key"]);
    }

    #[test]
    fn a_board_shows_a_payment_it_worked_out_itself() {
        let (mut boards, group) = group(2);
        let _ = group;
        // the vector is for another key: its change output is then just another address, and the
        // message is still worked out by the board
        let shown = unhex(PAYMENT);
        let sighash = bitcoin::read(&shown).unwrap().sighash;
        let before = boards[0].finger.asked;
        // a different message than the payment's: refused before any touch
        boards[0].shown = shown.clone();
        let r = boards[0].ask(S1, None, None, &[7u8; 32], &[]);
        assert_ne!(r.status, 0);
        assert!(r.text.contains("not what would be signed"), "{}", r.text);
        // the right message, but this payment does not fit the screen: refused before any touch
        boards[0].shown = shown;
        let r = boards[0].ask(S1, None, None, &sighash, &[]);
        assert_ne!(r.status, 0);
        assert!(r.text.contains("does not fit"), "{}", r.text);
        assert_eq!(boards[0].finger.asked, before);
    }

    #[test]
    fn the_status_light_follows_a_request() {
        let (mut boards, _) = group(2);
        // waiting for a touch, then approved; and once this board's part is done
        boards[0].finger.lights.clear();
        boards[0].finger.rests.clear();
        let ca = tag(0, &boards[0].ok(S1, b"hello", &[]).bytes);
        assert_eq!(boards[0].finger.lights, [LIGHT_AMBER, LIGHT_GREEN]);
        // green is news: five seconds later the board is to be at rest again
        assert_eq!(boards[0].finger.rests, [LIGHT_NEWS]);
        let cb = tag(1, &boards[1].ok(S1, b"hello", &[]).bytes);
        let package = boards[0].ok(PACKAGE, b"hello", &[ca, cb]).bytes;
        boards[0].ok(S2, &package, &[]);
        assert_eq!(boards[0].finger.lights, [LIGHT_AMBER, LIGHT_GREEN, LIGHT_GREEN]);
        // waiting, then not approved
        boards[1].finger.lights.clear();
        boards[1].finger.touches = false;
        assert_ne!(boards[1].ask(S1, None, None, b"hello", &[]).status, 0);
        assert_eq!(boards[1].finger.lights, [LIGHT_AMBER, LIGHT_RED]);
        // idle
        let board = &mut boards[1];
        ready(&mut board.slots, &mut board.finger);
        assert_eq!(boards[1].finger.lights.last(), Some(&LIGHT_BLUE));
        // and rest is READY on the screen, with the light blue
        assert_eq!(boards[1].finger.rest, Some(("READY".to_string(), LIGHT_BLUE)));
    }

    #[test]
    fn a_board_that_scrolls_is_given_the_whole_note() {
        let words = "x".repeat(200);
        let lines = note_lines(&words, 2, "Green: yes   Red: no", 40);
        // heading, account, ten lines of twenty letters, the prompt: nothing cut
        assert_eq!(lines.len(), 13);
        assert!(lines.iter().all(|(_, t)| !t.starts_with("...of")));
        assert_eq!(lines.last().unwrap().1, "Green: yes   Red: no");
    }

    #[test]
    fn a_long_note_is_cut_and_says_so() {
        let lines = note_lines(&"x".repeat(200), 2, "Touch pad to approve", ROWS);
        assert_eq!(lines.len(), ROWS);
        assert!(lines.iter().all(|(_, t)| t.chars().count() <= COLS));
        assert_eq!(lines[ROWS - 2].1, "...of 200 letters");
        let short = sign_lines(b"hello dabao", 1, "Touch pad to approve", ROWS);
        assert_eq!(short.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(), ["SIGN WITH SHARE 1", "hello dabao", "Touch pad to approve"]);
        assert!(sign_lines(&[7u8; 32], 1, "Touch pad to approve", ROWS).len() <= ROWS);
    }

    #[test]
    fn one_share_alone_signs_nothing() {
        let (mut boards, _) = group(3);
        let c = tag(0, &boards[0].ok(S1, b"m", &[]).bytes);
        // no package can be built from one party's commitments, or from the same party twice
        assert_eq!(boards[0].ask(PACKAGE, None, None, b"m", &[c.clone()]).status, ErrorCode::InvalidRequest as u64);
        let twice = [c.clone(), c.clone()];
        assert_eq!(boards[0].ask(PACKAGE, None, None, b"m", &twice).status, ErrorCode::InvalidRequest as u64);
        // and a board refuses a package that names it under another party's commitments
        let mut forged = c.clone();
        forged[0] = 2;
        let package = boards[0].ok(PACKAGE, b"m", &[c, forged]).bytes;
        let own = tag(0, &boards[0].ok(S2, &package, &[]).bytes);
        let mut copy = own.clone();
        copy[0] = 2;
        assert_ne!(boards[0].ask(COMBINE, None, None, &package, &[own, copy]).status, 0);
    }

    #[test]
    fn the_host_cannot_change_a_setup_message() {
        let (mut boards, _, sealed) = begin(3);
        let mut parts = deliveries(&sealed, 0);
        let last = parts[0].len() - 1;
        parts[0][last] ^= 1;
        assert_eq!(boards[0].ask(K3, None, None, &[], &parts).status, ErrorCode::InvalidRequest as u64);
        assert_eq!(boards[0].finger.asked, 0);
        // nor hand a board the message meant for another
        let (mut boards, _, sealed) = begin(3);
        let mut parts = deliveries(&sealed, 0);
        let for_third = sealed[1].iter().find(|p| p[0] == 3).unwrap();
        parts[0] = tag(1, &for_third[1..]);
        assert_eq!(boards[0].ask(K3, None, None, &[], &parts).status, ErrorCode::InvalidRequest as u64);
    }

    /// A host that puts its own setup key between boards 1 and 2 can read what
    /// they send each other. It can't do that without the setup checks differing.
    #[test]
    fn a_host_in_the_middle_changes_the_setup_check() {
        let n = 3;
        let mut boards: Vec<Board> = (0..n).map(|_| Board::new()).collect();
        let published: Vec<Vec<u8>> =
            (0..n).map(|i| boards[i].ask(K1, Some(i as u64 + 1), Some(3), &[], &[]).bytes).collect();
        let host = Channel::new();
        // what board `to` is told board `from` published
        let told = |to: usize, from: usize| {
            let mut p = published[from].clone();
            if to < 2 && from < 2 {
                p[..KEY_LEN].copy_from_slice(&host.public);
            }
            p
        };
        let mut sealed: Vec<Vec<Vec<u8>>> = (0..n)
            .map(|i| {
                let others: Vec<_> = (0..n).filter(|&j| j != i).map(|j| tag(j, &told(i, j))).collect();
                boards[i].ok(K2, &[], &others).parts
            })
            .collect();
        // the host opens what boards 1 and 2 sent each other and seals it again
        for (from, to) in [(0usize, 1usize), (1, 0)] {
            let (f, t) = (from as u8 + 1, to as u8 + 1);
            let part = sealed[from].iter_mut().find(|p| p[0] == t).unwrap();
            let read = open(&host.key(&published[from][..KEY_LEN], f, t).unwrap(), &part[1..]).unwrap();
            let again = seal(&host.key(&published[to][..KEY_LEN], f, t).unwrap(), &read).unwrap();
            part.truncate(1);
            part.extend_from_slice(&again);
        }
        let done: Vec<Reply> = (0..n).map(|i| boards[i].ok(K3, &[], &deliveries(&sealed, i))).collect();
        assert!(done.iter().all(|r| r.bytes == done[0].bytes), "the key itself looks fine");
        assert_ne!(done[0].text, done[2].text, "but boards 1 and 3 disagree about the setup");
        assert_ne!(done[1].text, done[2].text, "and so do boards 2 and 3");
    }

    #[test]
    fn the_share_survives_a_restart() {
        let (mut boards, group) = group(3);
        for b in boards.iter_mut() {
            b.mpc = Mpc::default();
        }
        let signature = sign(&mut boards, 0, 2, b"after a restart");
        assert!(valid(&group, b"after a restart", &signature));
    }

    #[test]
    fn nothing_is_signed_without_a_touch_on_each_board() {
        let (mut boards, _) = group(2);
        boards[1].finger.touches = false;
        let ca = tag(0, &boards[0].ok(S1, b"m", &[]).bytes);
        assert_eq!(boards[1].ask(S1, None, None, b"m", &[]).status, ErrorCode::UserRejected as u64);
        // board 2 made no commitment, so there is no package it would sign
        let mut forged = ca.clone();
        forged[0] = 2;
        let package = boards[0].ok(PACKAGE, b"m", &[ca, forged]).bytes;
        assert_eq!(boards[1].ask(S2, None, None, &package, &[]).status, ErrorCode::InvalidRequest as u64);
    }

    #[test]
    fn a_board_only_signs_the_message_it_was_touched_for() {
        let (mut boards, _) = group(2);
        let ca = tag(0, &boards[0].ok(S1, b"pay 1 to alice", &[]).bytes);
        let cb = tag(1, &boards[1].ok(S1, b"pay 1 to alice", &[]).bytes);
        let other = boards[0].ok(PACKAGE, b"pay 999 to mallory", &[ca.clone(), cb.clone()]).bytes;
        assert_eq!(boards[0].ask(S2, None, None, &other, &[]).status, ErrorCode::InvalidRequest as u64);
        // the refusal used the nonce up: the right package is refused too
        let right = boards[0].ok(PACKAGE, b"pay 1 to alice", &[ca, cb]).bytes;
        assert_eq!(boards[0].ask(S2, None, None, &right, &[]).status, ErrorCode::InvalidRequest as u64);
    }

    #[test]
    fn a_nonce_is_used_once() {
        let (mut boards, _) = group(2);
        let ca = tag(0, &boards[0].ok(S1, b"m", &[]).bytes);
        let cb = tag(1, &boards[1].ok(S1, b"m", &[]).bytes);
        let package = boards[0].ok(PACKAGE, b"m", &[ca, cb]).bytes;
        boards[0].ok(S2, &package, &[]);
        assert_eq!(boards[0].ask(S2, None, None, &package, &[]).status, ErrorCode::InvalidRequest as u64);
    }

    #[test]
    fn a_new_share_is_only_stored_after_a_touch() {
        let (mut boards, group) = group(2);
        // a second key generation that board 1 does not approve
        let a1 = boards[0].ask(K1, Some(1), None, &[], &[]).bytes;
        let b1 = boards[1].ask(K1, Some(2), None, &[], &[]).bytes;
        boards[0].ok(K2, &[], &[tag(1, &b1)]);
        let b2 = boards[1].ok(K2, &[], &[tag(0, &a1)]).parts;
        boards[0].finger.touches = false;
        let part = tag(1, &b2[0][1..]);
        assert_eq!(boards[0].ask(K3, None, None, &[], &[part]).status, ErrorCode::UserRejected as u64);
        assert_eq!(boards[0].ok(STATUS, &[], &[]).bytes, group, "the first share is still there");
    }

    #[test]
    fn a_board_without_a_share_says_so() {
        let mut a = Board::new();
        assert_eq!(a.ask(S1, None, None, b"m", &[]).status, ErrorCode::NotReady as u64);
        assert_eq!(a.finger.asked, 0);
        assert_eq!(a.ask(K2, None, None, &[], &[b"junk".to_vec()]).status, ErrorCode::InvalidRequest as u64);
        assert_eq!(a.ask(K1, Some(3), None, &[], &[]).status, ErrorCode::InvalidRequest as u64);
        assert_eq!(a.ask(K1, Some(4), Some(3), &[], &[]).status, ErrorCode::InvalidRequest as u64);
        assert_eq!(a.ask(K1, Some(1), Some(4), &[], &[]).status, ErrorCode::InvalidRequest as u64);
        assert_eq!(a.ask(K1, Some(3), Some(3), &[], &[]).status, 0);
    }
}
