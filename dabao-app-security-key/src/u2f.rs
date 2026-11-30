//! FIDO U2F (CTAP1): register, authenticate, version.
//!
//! Nothing is stored per site. The key holds one 32-byte secret; for each
//! registration it draws a random nonce and derives the site's P-256 key from
//! the secret, the site's ID hash and the nonce. The "key handle" the site
//! keeps is the nonce and a check value, so the key can be derived again at
//! login and a handle made for another site (or by another key) is refused.
//!
//! Registering and logging in both need a fresh touch (`Presence`). A host
//! asks again and again; until the touch it is told "conditions not
//! satisfied", which is how U2F says "waiting for the user".
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::store::{Counter, Slots};

pub const SW_OK: u16 = 0x9000;
pub const SW_CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
pub const SW_WRONG_DATA: u16 = 0x6A80;
pub const SW_WRONG_LENGTH: u16 = 0x6700;
pub const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;
pub const SW_CLA_NOT_SUPPORTED: u16 = 0x6E00;
/// Something the key needs (touch sensor, counter storage) doesn't work.
pub const SW_INTERNAL: u16 = 0x6F00;

const INS_REGISTER: u8 = 0x01;
const INS_AUTHENTICATE: u8 = 0x02;
const INS_VERSION: u8 = 0x03;
const AUTH_CHECK_ONLY: u8 = 0x07;
const AUTH_ENFORCE: u8 = 0x03;
const AUTH_DONT_ENFORCE: u8 = 0x08;

pub const HANDLE_LEN: usize = 64;

/// The attestation certificate sent with every registration, and its key.
///
/// U2F wants one. This one is self-signed and its private key is public (it
/// is in this repository), so it proves nothing about the device, and every
/// build shares it, so it doesn't identify one either. Sites that ask for
/// attestation "none" never see it.
pub const ATTESTATION_CERT: &[u8] = include_bytes!("attestation/cert.der");
const ATTESTATION_KEY: &[u8; 32] = include_bytes!("attestation/key.bin");

/// The person's "yes": a fresh touch.
pub trait Presence {
    /// Called each time the host asks for `request` (a hash of it). The first
    /// call starts waiting; a later call returns `Ok(true)` once a touch that
    /// began after that first call has been seen, and the touch is then used
    /// up. `Err` if the sensor can't be used.
    fn approved(&mut self, request: &[u8; 32]) -> Result<bool, String>;
    /// Development aid: what the sensor reads, as text. Approves nothing.
    fn probe(&mut self) -> String;
}

pub struct Key<P: Presence, S: Slots> {
    secret: Zeroizing<[u8; 32]>,
    counter: Counter<S>,
    presence: P,
}

fn hmac(secret: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn status(sw: u16) -> Vec<u8> {
    sw.to_be_bytes().to_vec()
}

/// Class, instruction, P1, and the data of a command APDU (short or extended
/// length encoding).
fn parse(apdu: &[u8]) -> Result<(u8, u8, u8, &[u8]), u16> {
    if apdu.len() < 4 {
        return Err(SW_WRONG_LENGTH);
    }
    let (head, rest) = apdu.split_at(4);
    let data = match rest {
        [] | [_] => &[][..],
        // extended: 0, length (2), data, then perhaps the expected reply length (2)
        [0, hi, lo, tail @ ..] => {
            let lc = u16::from_be_bytes([*hi, *lo]) as usize;
            if tail.is_empty() {
                // only an expected reply length
                &[][..]
            } else {
                tail.get(..lc).ok_or(SW_WRONG_LENGTH)?
            }
        }
        // short: length (1), data, then perhaps the expected reply length (1)
        [lc, tail @ ..] => tail.get(..*lc as usize).ok_or(SW_WRONG_LENGTH)?,
    };
    Ok((head[0], head[1], head[2], data))
}

impl<P: Presence, S: Slots> Key<P, S> {
    pub fn new(secret: Zeroizing<[u8; 32]>, counter: Counter<S>, presence: P) -> Self {
        Key { secret, counter, presence }
    }

    /// The site's private key for a nonce.
    fn site_key(&self, app: &[u8], nonce: &[u8]) -> SigningKey {
        // an output that isn't a valid private key is as good as impossible;
        // the round number makes the next try different
        for round in 0u8..=255 {
            let k = Zeroizing::new(hmac(&self.secret, &[b"u2f-key/site-key/v1", app, nonce, &[round]]));
            if let Ok(key) = SigningKey::from_slice(&k[..]) {
                return key;
            }
        }
        unreachable!("256 invalid private keys in a row")
    }

    fn handle_check(&self, app: &[u8], nonce: &[u8]) -> [u8; 32] {
        hmac(&self.secret, &[b"u2f-key/handle/v1", app, nonce])
    }

    /// The nonce of a key handle, if this key made it for this site.
    fn own_handle<'a>(&self, app: &[u8], handle: &'a [u8]) -> Option<&'a [u8]> {
        if handle.len() != HANDLE_LEN {
            return None;
        }
        let (nonce, check) = handle.split_at(32);
        let expected = self.handle_check(app, nonce);
        // compare without stopping at the first difference
        let diff = expected.iter().zip(check).fold(0u8, |d, (a, b)| d | (a ^ b));
        (diff == 0).then_some(nonce)
    }

    fn touched(&mut self, apdu: &[u8]) -> Result<(), u16> {
        match self.presence.approved(&Sha256::digest(apdu).into()) {
            Ok(true) => Ok(()),
            Ok(false) => Err(SW_CONDITIONS_NOT_SATISFIED),
            Err(why) => {
                log::error!("can't ask for a touch: {why}");
                Err(SW_INTERNAL)
            }
        }
    }

    /// Development aid: what the touch sensor reads. Approves nothing.
    pub fn probe(&mut self) -> String {
        self.presence.probe()
    }

    /// Answer one command APDU: reply data followed by the status word.
    pub fn apdu(&mut self, apdu: &[u8]) -> Vec<u8> {
        let result = match parse(apdu) {
            Err(sw) => Err(sw),
            Ok((cla, ..)) if cla != 0 => Err(SW_CLA_NOT_SUPPORTED),
            Ok((_, INS_VERSION, _, _)) => Ok(b"U2F_V2".to_vec()),
            Ok((_, INS_REGISTER, _, data)) => self.register(apdu, data),
            Ok((_, INS_AUTHENTICATE, p1, data)) => self.authenticate(apdu, p1, data),
            Ok(_) => Err(SW_INS_NOT_SUPPORTED),
        };
        match result {
            Ok(mut reply) => {
                reply.extend_from_slice(&SW_OK.to_be_bytes());
                reply
            }
            Err(sw) => status(sw),
        }
    }

    fn register(&mut self, apdu: &[u8], data: &[u8]) -> Result<Vec<u8>, u16> {
        if data.len() != 64 {
            return Err(SW_WRONG_LENGTH);
        }
        let (challenge, app) = data.split_at(32);
        self.touched(apdu)?;

        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce).map_err(|_| SW_INTERNAL)?;
        let key = self.site_key(app, &nonce);
        let public = key.verifying_key().to_encoded_point(false);
        let mut handle = nonce.to_vec();
        handle.extend_from_slice(&self.handle_check(app, &nonce));

        // signed by the attestation key: 0 || site || challenge || handle || public key
        let mut signed = vec![0u8];
        signed.extend_from_slice(app);
        signed.extend_from_slice(challenge);
        signed.extend_from_slice(&handle);
        signed.extend_from_slice(public.as_bytes());
        let attestation = SigningKey::from_slice(ATTESTATION_KEY).map_err(|_| SW_INTERNAL)?;
        let signature: Signature = attestation.sign(&signed);

        let mut reply = vec![0x05];
        reply.extend_from_slice(public.as_bytes());
        reply.push(HANDLE_LEN as u8);
        reply.extend_from_slice(&handle);
        reply.extend_from_slice(ATTESTATION_CERT);
        reply.extend_from_slice(signature.to_der().as_bytes());
        log::info!("registered a new site key");
        Ok(reply)
    }

    fn authenticate(&mut self, apdu: &[u8], p1: u8, data: &[u8]) -> Result<Vec<u8>, u16> {
        if data.len() < 65 || data.len() != 65 + data[64] as usize {
            return Err(SW_WRONG_LENGTH);
        }
        let (challenge, rest) = data.split_at(32);
        let (app, handle) = (&rest[..32], &rest[33..]);
        let Some(nonce) = self.own_handle(app, handle) else { return Err(SW_WRONG_DATA) };
        match p1 {
            // "is this handle yours?": yes is said as "a touch would be needed"
            AUTH_CHECK_ONLY => return Err(SW_CONDITIONS_NOT_SATISFIED),
            // signing without a touch is never done here, even when asked
            AUTH_ENFORCE | AUTH_DONT_ENFORCE => self.touched(apdu)?,
            _ => return Err(SW_WRONG_DATA),
        }
        let key = self.site_key(app, nonce);
        let count = self.counter.next().map_err(|why| {
            log::error!("signature counter: {why}");
            SW_INTERNAL
        })?;

        // signed by the site key: site || user present (1) || counter || challenge
        const USER_PRESENT: u8 = 0x01;
        let mut signed = app.to_vec();
        signed.push(USER_PRESENT);
        signed.extend_from_slice(&count.to_be_bytes());
        signed.extend_from_slice(challenge);
        let signature: Signature = key.sign(&signed);

        let mut reply = vec![USER_PRESENT];
        reply.extend_from_slice(&count.to_be_bytes());
        reply.extend_from_slice(signature.to_der().as_bytes());
        log::info!("signed a login, counter {count}");
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;

    use super::*;
    use crate::store::tests::Mem;

    /// Says yes on the second call for the same request, like a touch that
    /// comes after the first ask.
    #[derive(Default)]
    struct SecondAsk(Option<[u8; 32]>);

    impl Presence for SecondAsk {
        fn approved(&mut self, request: &[u8; 32]) -> Result<bool, String> {
            if self.0.as_ref() == Some(request) {
                self.0 = None;
                return Ok(true);
            }
            self.0 = Some(*request);
            Ok(false)
        }

        fn probe(&mut self) -> String {
            String::new()
        }
    }

    fn key(secret: u8) -> Key<SecondAsk, Mem> {
        Key::new(Zeroizing::new([secret; 32]), Counter::load(Mem::default()).unwrap(), SecondAsk::default())
    }

    fn apdu(ins: u8, p1: u8, data: &[u8]) -> Vec<u8> {
        let mut a = vec![0, ins, p1, 0, 0, (data.len() >> 8) as u8, data.len() as u8];
        a.extend_from_slice(data);
        a.extend_from_slice(&[0, 0]);
        a
    }

    fn sw(reply: &[u8]) -> u16 {
        u16::from_be_bytes(reply[reply.len() - 2..].try_into().unwrap())
    }

    /// Ask until the touch: the first answer is "waiting".
    fn with_touch<P: Presence, S: Slots>(k: &mut Key<P, S>, a: &[u8]) -> Vec<u8> {
        assert_eq!(k.apdu(a), status(SW_CONDITIONS_NOT_SATISFIED), "nothing without a touch");
        k.apdu(a)
    }

    struct Registered {
        public: VerifyingKey,
        handle: Vec<u8>,
    }

    fn register(k: &mut Key<SecondAsk, Mem>, app: &[u8; 32]) -> Registered {
        let challenge = [0xC1u8; 32];
        let reply = with_touch(k, &apdu(INS_REGISTER, 0, &[&challenge[..], &app[..]].concat()));
        assert_eq!(sw(&reply), SW_OK);
        assert_eq!(reply[0], 0x05);
        let public = &reply[1..66];
        assert_eq!(reply[66] as usize, HANDLE_LEN);
        let handle = &reply[67..67 + HANDLE_LEN];
        let cert = &reply[67 + HANDLE_LEN..][..ATTESTATION_CERT.len()];
        assert_eq!(cert, ATTESTATION_CERT);
        let signature = &reply[67 + HANDLE_LEN + cert.len()..reply.len() - 2];

        // the attestation signature verifies with the attestation key
        let signed = [&[0u8][..], app, &challenge, handle, public].concat();
        let attestation = SigningKey::from_slice(ATTESTATION_KEY).unwrap();
        attestation.verifying_key().verify(&signed, &Signature::from_der(signature).unwrap()).unwrap();
        Registered { public: VerifyingKey::from_sec1_bytes(public).unwrap(), handle: handle.to_vec() }
    }

    fn auth_data(app: &[u8; 32], challenge: &[u8; 32], handle: &[u8]) -> Vec<u8> {
        [&challenge[..], &app[..], &[handle.len() as u8], handle].concat()
    }

    #[test]
    fn version() {
        assert_eq!(key(1).apdu(&[0, INS_VERSION, 0, 0]), b"U2F_V2\x90\x00");
        assert_eq!(key(1).apdu(&[0, INS_VERSION, 0, 0, 0, 0, 0]), b"U2F_V2\x90\x00", "extended, no data");
        assert_eq!(key(1).apdu(&[0x80, INS_VERSION, 0, 0]), status(SW_CLA_NOT_SUPPORTED));
        assert_eq!(key(1).apdu(&[0, 0x77, 0, 0]), status(SW_INS_NOT_SUPPORTED));
        assert_eq!(key(1).apdu(&[0, 1]), status(SW_WRONG_LENGTH));
    }

    #[test]
    fn register_then_login() {
        let mut k = key(7);
        let app = [0xA9u8; 32];
        let reg = register(&mut k, &app);

        let mut last = 0;
        for i in 0..3u8 {
            let challenge = [i; 32];
            let reply = with_touch(&mut k, &apdu(INS_AUTHENTICATE, AUTH_ENFORCE, &auth_data(&app, &challenge, &reg.handle)));
            assert_eq!(sw(&reply), SW_OK);
            assert_eq!(reply[0], 1, "user present");
            let count = u32::from_be_bytes(reply[1..5].try_into().unwrap());
            assert!(count > last, "the counter goes up");
            last = count;
            let signed = [&app[..], &[1], &reply[1..5], &challenge].concat();
            reg.public.verify(&signed, &Signature::from_der(&reply[5..reply.len() - 2]).unwrap()).unwrap();
        }
    }

    #[test]
    fn handles_are_bound_to_the_site_and_the_key() {
        let mut k = key(7);
        let (app, other) = ([0xA9u8; 32], [0xAAu8; 32]);
        let reg = register(&mut k, &app);
        let challenge = [3u8; 32];
        let check = |k: &mut Key<SecondAsk, Mem>, app: &[u8; 32], handle: &[u8]| {
            k.apdu(&apdu(INS_AUTHENTICATE, AUTH_CHECK_ONLY, &auth_data(app, &challenge, handle)))
        };
        assert_eq!(check(&mut k, &app, &reg.handle), status(SW_CONDITIONS_NOT_SATISFIED), "ours");
        assert_eq!(check(&mut k, &other, &reg.handle), status(SW_WRONG_DATA), "another site");
        assert_eq!(check(&mut key(8), &app, &reg.handle), status(SW_WRONG_DATA), "another key");
        let mut bent = reg.handle.clone();
        bent[40] ^= 1;
        assert_eq!(check(&mut k, &app, &bent), status(SW_WRONG_DATA), "altered");
        assert_eq!(check(&mut k, &app, &reg.handle[..40]), status(SW_WRONG_DATA), "short");
        // a foreign handle is refused before any touch is asked for
        let enforce = apdu(INS_AUTHENTICATE, AUTH_ENFORCE, &auth_data(&other, &challenge, &reg.handle));
        assert_eq!(k.apdu(&enforce), status(SW_WRONG_DATA));
        assert_eq!(k.apdu(&enforce), status(SW_WRONG_DATA));
    }

    #[test]
    fn no_signature_without_a_touch_even_if_asked() {
        let mut k = key(7);
        let app = [0xA9u8; 32];
        let reg = register(&mut k, &app);
        let a = apdu(INS_AUTHENTICATE, AUTH_DONT_ENFORCE, &auth_data(&app, &[1; 32], &reg.handle));
        assert_eq!(k.apdu(&a), status(SW_CONDITIONS_NOT_SATISFIED));
    }

    #[test]
    fn two_registrations_give_two_keys() {
        let mut k = key(7);
        let app = [0xA9u8; 32];
        let (a, b) = (register(&mut k, &app), register(&mut k, &app));
        assert!(a.handle != b.handle && a.public != b.public);
    }

    #[test]
    fn short_apdus_work_too() {
        let mut k = key(7);
        let data = [[1u8; 32], [2u8; 32]].concat();
        let mut a = vec![0, INS_REGISTER, 0, 0, 64];
        a.extend_from_slice(&data);
        assert_eq!(sw(&with_touch(&mut k, &a)), SW_OK);
        assert_eq!(k.apdu(&[0, INS_REGISTER, 0, 0, 64, 1, 2]), status(SW_WRONG_LENGTH), "data cut short");
        assert_eq!(k.apdu(&apdu(INS_REGISTER, 0, &data[..63])), status(SW_WRONG_LENGTH));
    }
}
