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
    /// The message this board was touched for, and the nonce made for it.
    signing: Option<(Vec<u8>, frost::round1::SigningNonces)>,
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
fn save(slots: &mut dyn Slots, key: &KeyPackage, group: &PublicKeyPackage, check: &Check) -> Result<(), Failure> {
    let key_bytes = key.serialize().map_err(internal("share"))?;
    let mut blob = key_bytes.clone();
    blob.extend_from_slice(&group.serialize().map_err(internal("group"))?);
    blob.extend_from_slice(check);
    if blob.len() > DATA_SLOTS * 32 {
        return Err((ErrorCode::Internal, format!("the share needs {} bytes of storage", blob.len())));
    }
    let failed = || (ErrorCode::Internal, "can't store the share".to_string());
    // an old header must not describe half-written new data
    if !slots.write(FIRST_SLOT, &[0u8; 32]) {
        return Err(failed());
    }
    for (i, chunk) in blob.chunks(32).enumerate() {
        let mut slot = [0u8; 32];
        slot[..chunk.len()].copy_from_slice(chunk);
        if !slots.write(FIRST_SLOT + 1 + i, &slot) {
            return Err(failed());
        }
    }
    if !slots.write(FIRST_SLOT, &header(&blob, key_bytes.len())) {
        return Err(failed());
    }
    match load(slots) {
        Some((k, _, _)) if k.serialize().ok() == Some(key_bytes) => Ok(()),
        _ => Err((ErrorCode::Internal, "the share doesn't read back".into())),
    }
}

/// The stored share, group data and setup check, if a complete share is stored.
fn load(slots: &mut dyn Slots) -> Option<(KeyPackage, PublicKeyPackage, Check)> {
    let h = slots.read(FIRST_SLOT)?;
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
        blob.extend_from_slice(&slots.read(FIRST_SLOT + 1 + i)?);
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

fn stored(slots: &mut dyn Slots) -> Result<(KeyPackage, PublicKeyPackage), Failure> {
    let (key, group, _) =
        load(slots).ok_or((ErrorCode::NotReady, "this board holds no share: generate a key first".to_string()))?;
    Ok((key, group))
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

fn wrap(colour: u16, text: &str, width: usize) -> Vec<ScreenLine> {
    let all: Vec<char> = text.chars().collect();
    all.chunks(width.max(1)).map(|c| (colour, c.iter().collect())).collect()
}

/// The screen for one signing request. Text that is all printable is shown as
/// text (a long one is cut, and says so); anything else as a fingerprint: the
/// 32 bytes themselves, or the SHA-256 of a longer message.
fn sign_lines(message: &[u8], share: u8, prompt: &str) -> Vec<ScreenLine> {
    let mut lines = wrap(YELLOW, &format!("SIGN WITH SHARE {share}"), COLS);
    if message.iter().all(|b| (b' '..=b'~').contains(b)) {
        let mut body = wrap(WHITE, &String::from_utf8_lossy(message), COLS);
        let room = ROWS - 3;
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
fn note_lines(words: &str, share: u8, prompt: &str) -> Vec<ScreenLine> {
    let mut lines = wrap(YELLOW, "POST PUBLIC NOTE", COLS);
    lines.extend(wrap(GREY, &format!("Nostr, share {share}"), COLS));
    let mut body = wrap(WHITE, words, COLS);
    let room = ROWS - 4;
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

/// The screen between requests: what just happened.
fn status(confirm: &mut dyn Confirm, head: &str, colour: u16, more: &str) {
    let mut lines = wrap(colour, head, COLS);
    lines.push((WHITE, String::new()));
    lines.extend(wrap(WHITE, "Seedless MPC signer", COLS));
    lines.extend(wrap(GREY, &format!("version {}", crate::VERSION), COLS));
    if !more.is_empty() {
        lines.push((WHITE, String::new()));
        lines.extend(wrap(CYAN, more, COLS));
    }
    lines.truncate(ROWS);
    confirm.show(&lines).ok();
}

/// What this board holds, for the screen.
pub fn ready(slots: &mut dyn Slots, confirm: &mut dyn Confirm) {
    match load(slots) {
        Some((key, group, check)) => {
            let share = key.identifier().serialize().last().copied().unwrap_or(0);
            let more = format!("Share {share} of {}     Check {}", group.verifying_shares().len(), hex(&check));
            status(confirm, "READY", GREEN, &more)
        }
        None => status(confirm, "READY", GREEN, "No key share yet"),
    }
}

/// Ask the person holding the board. What is asked goes on the screen first, in
/// full: if it can't be shown, nothing is asked.
fn touch(confirm: &mut dyn Confirm, what: &str, lines: &[ScreenLine]) -> Result<(), Failure> {
    let (how, secs) = (confirm.how(), confirm.timeout().as_secs());
    confirm.show(lines).map_err(|why| (ErrorCode::NotReady, format!("can't show the request: {why}")))?;
    log::info!("{what}: {how} within {secs} s to approve");
    match confirm.confirm() {
        Decision::Approved => Ok(()),
        Decision::TimedOut(seen) => {
            status(confirm, "NOT APPROVED", RED, "");
            Err((ErrorCode::UserRejected, format!("not approved: {how} within {secs} s ({seen})")))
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
        match req.command {
            protocol::CMD_MPC_STATUS => Ok(match load(slots) {
                Some((key, group, check)) => {
                    let id = key.identifier().serialize();
                    let text = format!(
                        "holds share {} of {}, setup check {}",
                        id.last().copied().unwrap_or(0),
                        group.verifying_shares().len(),
                        hex(&check)
                    );
                    let public = group.verifying_key().serialize().map_err(internal("group key"))?;
                    protocol::text_and_bytes_response(&text, &public)
                }
                None => protocol::message_response("holds no share"),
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
                // storing replaces any share this board held: that takes a touch
                let mut lines = wrap(YELLOW, "STORE NEW KEY SHARE", COLS);
                lines.extend(wrap(WHITE, &format!("Share {} of {total}", key.identifier().serialize().last().copied().unwrap_or(0)), COLS));
                lines.extend(wrap(ORANGE, "Replaces any share  on this board", COLS));
                lines.extend(wrap(GREY, "Setup check:", COLS));
                lines.extend(wrap(CYAN, &hex(&check), COLS));
                lines.extend(wrap(GREEN, confirm.prompt(), COLS));
                touch(confirm, "store a new key share", &lines)?;
                save(slots, &key, &group, &check)?;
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
                let (key, group) = stored(slots)?;
                self.signing = None;
                let share = key.identifier().serialize().last().copied().unwrap_or(0);
                let lines = if req.shown.is_empty() {
                    sign_lines(&req.data, share, confirm.prompt())
                } else {
                    // the board works the message out again from what it shows
                    if Sha256::digest(&req.shown)[..] != req.data[..] {
                        return Err(invalid("what would be shown is not what would be signed"));
                    }
                    let public = group.verifying_key().serialize().map_err(internal("group key"))?;
                    let words = note_text(&req.shown, &public[1..]).map_err(invalid)?;
                    note_lines(&words, share, confirm.prompt())
                };
                touch(confirm, "sign with this board's share", &lines)?;
                status(confirm, "APPROVED", GREEN, "Waiting for the     other signer");
                let (nonces, commitments) = frost::round1::commit(key.signing_share(), &mut OsRng);
                self.signing = Some((req.data.clone(), nonces));
                Ok(protocol::bytes_response(&commitments.serialize().map_err(internal("commitments"))?))
            }
            protocol::CMD_MPC_SIGN_2 => {
                // taken, not borrowed: the nonce is gone whatever happens next
                let (message, nonces) = self.signing.take().ok_or(invalid("sign step 1 comes first"))?;
                let package = frost::SigningPackage::deserialize(&req.data).map_err(bad("signing package"))?;
                if package.message() != &message {
                    return Err(invalid("that is not the message this board was touched for"));
                }
                let (key, _) = stored(slots)?;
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
                let (_, group) = stored(slots)?;
                // the key the signature is for: the shared key, or its Taproot output key
                let group = if req.taproot { group.tweak::<&[u8]>(None) } else { group };
                let signature = frost::aggregate(&package, &shares, &group).map_err(bad("combining the shares"))?;
                group
                    .verifying_key()
                    .verify(package.message(), &signature)
                    .map_err(internal("the combined signature does not verify"))?;
                Ok(protocol::bytes_response(&signature.serialize().map_err(internal("signature"))?))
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
    }

    impl Confirm for Finger {
        fn how(&self) -> &'static str { "test" }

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
    }

    impl Board {
        fn new() -> Self {
            Board { mpc: Mpc::default(), slots: Mem::default(), finger: Finger { touches: true, asked: 0, screen: Vec::new() }, taproot: false, shown: Vec::new() }
        }

        fn ask(&mut self, command: u64, id: Option<u64>, total: Option<u64>, data: &[u8], parts: &[Vec<u8>]) -> Reply {
            let req = MpcRequest { command, id, total, taproot: self.taproot, data: data.to_vec(), parts: parts.to_vec(), shown: core::mem::take(&mut self.shown) };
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

    #[test]
    fn a_long_note_is_cut_and_says_so() {
        let lines = note_lines(&"x".repeat(200), 2, "Touch pad to approve");
        assert_eq!(lines.len(), ROWS);
        assert!(lines.iter().all(|(_, t)| t.chars().count() <= COLS));
        assert_eq!(lines[ROWS - 2].1, "...of 200 letters");
        let short = sign_lines(b"hello dabao", 1, "Touch pad to approve");
        assert_eq!(short.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(), ["SIGN WITH SHARE 1", "hello dabao", "Touch pad to approve"]);
        assert!(sign_lines(&[7u8; 32], 1, "Touch pad to approve").len() <= ROWS);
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
