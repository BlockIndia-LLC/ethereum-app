//! Two-party signing: this board holds one share of a key, another board holds
//! the other, and the two produce one ordinary Schnorr signature together
//! (FROST, secp256k1, BIP-340, 2-of-2). The whole key never exists anywhere,
//! not at key generation and not while signing.
//!
//! The host only carries messages between the two boards. Nothing it carries
//! is secret, and each board checks what it is given:
//!
//! * key generation has no dealer (`keygen-1..3`); the share is stored, in the
//!   keystore, only after a touch;
//! * a signature needs a touch on *each* board (`sign-1`), and a board only
//!   completes it (`sign-2`) for the message it was touched for;
//! * a nonce is used once: `sign-2` consumes it, whether it succeeds or not.
//!
//! What is not covered: the board still can't show the message it is asked to
//! sign (the build with a display does that), and a host that withholds
//! messages can stop a signature, though it can't forge one.
use std::collections::BTreeMap;

use frost::keys::dkg;
use frost::keys::{KeyPackage, PublicKeyPackage};
use frost::Identifier;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

use crate::confirm::{Confirm, Decision};
use crate::protocol::{self, ErrorCode, MpcRequest};
use crate::signer::store::{Slot, Slots};

/// First slot of the share, counted from the burner seed's first. On the board
/// that is keystore application slot 160 (header) and 161..172 (data): clear of
/// the seed (132..133) and of the security key build's slots (140..142).
const FIRST_SLOT: usize = 28;
/// Slots of 32 bytes after the header slot: room for the share and the group's public data.
const DATA_SLOTS: usize = 12;
const MAGIC: &[u8; 8] = b"MPCKEY01";
/// Longest message accepted for signing.
const MAX_MESSAGE: usize = 4096;

type Failure = (ErrorCode, String);

fn invalid(what: &str) -> Failure { (ErrorCode::InvalidRequest, what.into()) }

fn bad<E: core::fmt::Debug>(what: &'static str) -> impl Fn(E) -> Failure {
    move |e| (ErrorCode::InvalidRequest, format!("{what}: {e:?}"))
}

fn internal<E: core::fmt::Debug>(what: &'static str) -> impl Fn(E) -> Failure {
    move |e| (ErrorCode::Internal, format!("{what}: {e:?}"))
}

enum Keygen {
    Idle,
    One { me: Identifier, secret: dkg::round1::SecretPackage },
    Two { secret: dkg::round2::SecretPackage, peer: BTreeMap<Identifier, dkg::round1::Package> },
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

/// Store the share and the group's public data: the data first and the header
/// last, so a share is only used once it is completely stored.
fn save(slots: &mut dyn Slots, key: &KeyPackage, group: &PublicKeyPackage) -> Result<(), Failure> {
    let key_bytes = key.serialize().map_err(internal("share"))?;
    let mut blob = key_bytes.clone();
    blob.extend_from_slice(&group.serialize().map_err(internal("group"))?);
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
        Some((k, _)) if k.serialize().ok() == Some(key_bytes) => Ok(()),
        _ => Err((ErrorCode::Internal, "the share doesn't read back".into())),
    }
}

/// The stored share and group data, if a complete share is stored.
fn load(slots: &mut dyn Slots) -> Option<(KeyPackage, PublicKeyPackage)> {
    let h = slots.read(FIRST_SLOT)?;
    if &h[..8] != MAGIC {
        return None;
    }
    let key_len = u16::from_be_bytes([h[8], h[9]]) as usize;
    let len = u16::from_be_bytes([h[10], h[11]]) as usize;
    if key_len > len || len > DATA_SLOTS * 32 {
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
    let group = PublicKeyPackage::deserialize(&blob[key_len..]).ok()?;
    blob.iter_mut().for_each(|b| *b = 0);
    Some((key, group))
}

fn stored(slots: &mut dyn Slots) -> Result<(KeyPackage, PublicKeyPackage), Failure> {
    load(slots).ok_or((ErrorCode::NotReady, "this board holds no share: generate a key first".into()))
}

fn touch(confirm: &mut dyn Confirm, what: &str) -> Result<(), Failure> {
    let (how, secs) = (confirm.how(), confirm.timeout().as_secs());
    log::info!("{what}: {how} within {secs} s to approve");
    match confirm.confirm() {
        Decision::Approved => Ok(()),
        Decision::TimedOut(seen) => {
            Err((ErrorCode::UserRejected, format!("not approved: {how} within {secs} s ({seen})")))
        }
        Decision::Unavailable(why) => Err((ErrorCode::NotReady, format!("can't ask for approval: {why}"))),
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
                Some((key, group)) => {
                    let id = key.identifier().serialize();
                    let text = format!("holds share {} of 2", id.last().copied().unwrap_or(0));
                    let public = group.verifying_key().serialize().map_err(internal("group key"))?;
                    protocol::text_and_bytes_response(&text, &public)
                }
                None => protocol::message_response("holds no share"),
            }),

            // ---- key generation, three steps, no dealer
            protocol::CMD_MPC_KEYGEN_1 => {
                let me = match req.id {
                    Some(n @ (1 | 2)) => Identifier::try_from(n as u16).map_err(internal("identifier"))?,
                    _ => return Err(invalid("the party number is 1 or 2")),
                };
                let (secret, package) = dkg::part1(me, 2, 2, OsRng).map_err(internal("keygen step 1"))?;
                self.keygen = Keygen::One { me, secret };
                Ok(protocol::bytes_response(&package.serialize().map_err(internal("package"))?))
            }
            protocol::CMD_MPC_KEYGEN_2 => {
                let Keygen::One { me, secret } = core::mem::replace(&mut self.keygen, Keygen::Idle) else {
                    return Err(invalid("keygen step 1 comes first"));
                };
                let other = if me == Identifier::try_from(1u16).map_err(internal("identifier"))? { 2u16 } else { 1 };
                let other = Identifier::try_from(other).map_err(internal("identifier"))?;
                let theirs = dkg::round1::Package::deserialize(&req.data).map_err(bad("the other board's step 1"))?;
                let peer = BTreeMap::from([(other, theirs)]);
                let (secret, mut out) = dkg::part2(secret, &peer).map_err(bad("keygen step 2"))?;
                let package = out.remove(&other).ok_or((ErrorCode::Internal, "no package for the other board".into()))?;
                self.keygen = Keygen::Two { secret, peer };
                Ok(protocol::bytes_response(&package.serialize().map_err(internal("package"))?))
            }
            protocol::CMD_MPC_KEYGEN_3 => {
                let Keygen::Two { secret, peer } = core::mem::replace(&mut self.keygen, Keygen::Idle) else {
                    return Err(invalid("keygen step 2 comes first"));
                };
                let other = *peer.keys().next().ok_or((ErrorCode::Internal, "no peer".into()))?;
                let theirs = dkg::round2::Package::deserialize(&req.data).map_err(bad("the other board's step 2"))?;
                let (key, group) =
                    dkg::part3(&secret, &peer, &BTreeMap::from([(other, theirs)])).map_err(bad("keygen step 3"))?;
                // storing replaces any share this board held: that takes a touch
                touch(confirm, "store a new key share")?;
                save(slots, &key, &group)?;
                self.signing = None;
                log::info!("new key share stored");
                Ok(protocol::bytes_response(&group.verifying_key().serialize().map_err(internal("group key"))?))
            }

            // ---- one signature, two steps
            protocol::CMD_MPC_SIGN_1 => {
                if req.data.is_empty() || req.data.len() > MAX_MESSAGE {
                    return Err(invalid("a message of 1 to 4096 bytes"));
                }
                let (key, _) = stored(slots)?;
                self.signing = None;
                touch(confirm, "sign with this board's share")?;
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
                let share = frost::round2::sign(&package, &nonces, &key).map_err(bad("sign step 2"))?;
                log::info!("signed with this board's share");
                Ok(protocol::bytes_response(&share.serialize()))
            }

            // ---- public arithmetic, for a host that has none: no secret is used
            protocol::CMD_MPC_PACKAGE => {
                if req.data.is_empty() || req.data.len() > MAX_MESSAGE || req.parts.len() != 2 {
                    return Err(invalid("a message and two commitments"));
                }
                let mut commitments = BTreeMap::new();
                for (n, part) in (1u16..).zip(&req.parts) {
                    let c = frost::round1::SigningCommitments::deserialize(part).map_err(bad("commitments"))?;
                    commitments.insert(Identifier::try_from(n).map_err(internal("identifier"))?, c);
                }
                let package = frost::SigningPackage::new(commitments, &req.data);
                Ok(protocol::bytes_response(&package.serialize().map_err(internal("package"))?))
            }
            protocol::CMD_MPC_COMBINE => {
                if req.parts.len() != 2 {
                    return Err(invalid("two signature shares"));
                }
                let package = frost::SigningPackage::deserialize(&req.data).map_err(bad("signing package"))?;
                let mut shares = BTreeMap::new();
                for (n, part) in (1u16..).zip(&req.parts) {
                    let s = frost::round2::SignatureShare::deserialize(part).map_err(bad("signature share"))?;
                    shares.insert(Identifier::try_from(n).map_err(internal("identifier"))?, s);
                }
                let (_, group) = stored(slots)?;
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
    }

    impl Confirm for Finger {
        fn how(&self) -> &'static str { "test" }

        fn timeout(&self) -> Duration { Duration::from_secs(0) }

        fn confirm(&mut self) -> Decision {
            self.asked += 1;
            if self.touches { Decision::Approved } else { Decision::TimedOut("no finger".into()) }
        }

        fn probe(&mut self) -> String { String::new() }
    }

    struct Board {
        mpc: Mpc,
        slots: Mem,
        finger: Finger,
    }

    impl Board {
        fn new() -> Self {
            Board { mpc: Mpc::default(), slots: Mem::default(), finger: Finger { touches: true, asked: 0 } }
        }

        /// The reply's status and its bytes field.
        fn ask(&mut self, command: u64, id: Option<u64>, data: &[u8], parts: &[&[u8]]) -> (u64, Vec<u8>) {
            let req = MpcRequest {
                command,
                id,
                data: data.to_vec(),
                parts: parts.iter().map(|p| p.to_vec()).collect(),
            };
            let reply = self.mpc.request(&req, &mut self.slots, &mut self.finger);
            let Value::Map(map) = ciborium::from_reader(&reply[..]).unwrap() else { panic!() };
            let field = |k: u64| map.iter().find(|(key, _)| key == &Value::Integer(k.into())).map(|(_, v)| v.clone());
            let status = match field(1) {
                Some(Value::Integer(i)) => u64::try_from(i).unwrap(),
                _ => panic!(),
            };
            let bytes = match field(8) {
                Some(Value::Bytes(b)) => b,
                _ => Vec::new(),
            };
            (status, bytes)
        }

        fn ok(&mut self, command: u64, id: Option<u64>, data: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let (status, bytes) = self.ask(command, id, data, parts);
            assert_eq!(status, 0, "command {command}");
            bytes
        }
    }

    use protocol::{
        CMD_MPC_COMBINE as COMBINE, CMD_MPC_KEYGEN_1 as K1, CMD_MPC_KEYGEN_2 as K2, CMD_MPC_KEYGEN_3 as K3,
        CMD_MPC_PACKAGE as PACKAGE, CMD_MPC_SIGN_1 as S1, CMD_MPC_SIGN_2 as S2, CMD_MPC_STATUS as STATUS,
    };

    /// Two boards with a key generated between them; the group's public key.
    fn pair() -> (Board, Board, Vec<u8>) {
        let (mut a, mut b) = (Board::new(), Board::new());
        let a1 = a.ok(K1, Some(1), &[], &[]);
        let b1 = b.ok(K1, Some(2), &[], &[]);
        let a2 = a.ok(K2, None, &b1, &[]);
        let b2 = b.ok(K2, None, &a1, &[]);
        let key_a = a.ok(K3, None, &b2, &[]);
        let key_b = b.ok(K3, None, &a2, &[]);
        assert_eq!(key_a, key_b, "both boards hold the same group key");
        (a, b, key_a)
    }

    fn sign(a: &mut Board, b: &mut Board, message: &[u8]) -> Vec<u8> {
        let ca = a.ok(S1, None, message, &[]);
        let cb = b.ok(S1, None, message, &[]);
        let package = a.ok(PACKAGE, None, message, &[&ca, &cb]);
        let sa = a.ok(S2, None, &package, &[]);
        let sb = b.ok(S2, None, &package, &[]);
        b.ok(COMBINE, None, &package, &[&sa, &sb])
    }

    #[test]
    fn two_boards_make_a_key_and_sign() {
        let (mut a, mut b, group) = pair();
        assert_eq!(group.len(), 33);
        assert_eq!(a.ok(STATUS, None, &[], &[]), group);
        let signature = sign(&mut a, &mut b, b"pay 1 to alice");
        assert_eq!(signature.len(), 64);
        let key = frost::VerifyingKey::deserialize(&group).unwrap();
        let sig = frost::Signature::deserialize(&signature).unwrap();
        assert!(key.verify(b"pay 1 to alice", &sig).is_ok());
        assert!(key.verify(b"pay 1 to mallory", &sig).is_err());
        // and again: a fresh nonce each time
        assert_ne!(sign(&mut a, &mut b, b"pay 1 to alice"), signature);
    }

    #[test]
    fn the_share_survives_a_restart() {
        let (mut a, mut b, group) = pair();
        a.mpc = Mpc::default();
        b.mpc = Mpc::default();
        let signature = sign(&mut a, &mut b, b"after a restart");
        let key = frost::VerifyingKey::deserialize(&group).unwrap();
        assert!(key.verify(b"after a restart", &frost::Signature::deserialize(&signature).unwrap()).is_ok());
    }

    #[test]
    fn nothing_is_signed_without_a_touch_on_each_board() {
        let (mut a, mut b, _) = pair();
        b.finger.touches = false;
        let ca = a.ok(S1, None, b"m", &[]);
        assert_eq!(b.ask(S1, None, b"m", &[]).0, ErrorCode::UserRejected as u64);
        // board b made no commitment, so there is no package it would sign
        let forged = a.ok(PACKAGE, None, b"m", &[&ca, &ca]);
        assert_eq!(b.ask(S2, None, &forged, &[]).0, ErrorCode::InvalidRequest as u64);
    }

    #[test]
    fn a_board_only_signs_the_message_it_was_touched_for() {
        let (mut a, mut b, _) = pair();
        let ca = a.ok(S1, None, b"pay 1 to alice", &[]);
        let cb = b.ok(S1, None, b"pay 1 to alice", &[]);
        let other = a.ok(PACKAGE, None, b"pay 999 to mallory", &[&ca, &cb]);
        assert_eq!(a.ask(S2, None, &other, &[]).0, ErrorCode::InvalidRequest as u64);
        // the refusal used the nonce up: the right package is refused too
        let right = a.ok(PACKAGE, None, b"pay 1 to alice", &[&ca, &cb]);
        assert_eq!(a.ask(S2, None, &right, &[]).0, ErrorCode::InvalidRequest as u64);
    }

    #[test]
    fn a_nonce_is_used_once() {
        let (mut a, mut b, _) = pair();
        let ca = a.ok(S1, None, b"m", &[]);
        let cb = b.ok(S1, None, b"m", &[]);
        let package = a.ok(PACKAGE, None, b"m", &[&ca, &cb]);
        a.ok(S2, None, &package, &[]);
        assert_eq!(a.ask(S2, None, &package, &[]).0, ErrorCode::InvalidRequest as u64);
    }

    #[test]
    fn a_new_share_is_only_stored_after_a_touch() {
        let (mut a, mut b, group) = pair();
        // a second key generation that board a does not approve
        let a1 = a.ok(K1, Some(1), &[], &[]);
        let b1 = b.ok(K1, Some(2), &[], &[]);
        a.ok(K2, None, &b1, &[]);
        let b2 = b.ok(K2, None, &a1, &[]);
        a.finger.touches = false;
        assert_eq!(a.ask(K3, None, &b2, &[]).0, ErrorCode::UserRejected as u64);
        assert_eq!(a.ok(STATUS, None, &[], &[]), group, "the first share is still there");
    }

    #[test]
    fn a_board_without_a_share_says_so() {
        let mut a = Board::new();
        assert_eq!(a.ask(S1, None, b"m", &[]).0, ErrorCode::NotReady as u64);
        assert_eq!(a.finger.asked, 0);
        assert_eq!(a.ask(K2, None, b"junk", &[]).0, ErrorCode::InvalidRequest as u64);
        assert_eq!(a.ask(K1, Some(3), &[], &[]).0, ErrorCode::InvalidRequest as u64);
    }
}
