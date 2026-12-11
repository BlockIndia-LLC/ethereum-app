//! Wire protocol: `length (u32 BE) || type (u8) || message`, and the custom
//! CBOR messages (type 0x02) described in `protocol.cddl`.
use ciborium::value::{Integer, Value};
use signer_core::DerivationPath;

/// ERC-4527 CBOR: `eth-sign-request` in, `eth-signature` out.
pub const TYPE_ERC4527: u8 = 0x01;
/// Custom CBOR commands (`protocol.cddl`).
pub const TYPE_CUSTOM: u8 = 0x02;
/// Largest `type || message` accepted.
pub const MAX_LEN: usize = 65536;
/// Deepest derivation path accepted.
pub const MAX_PATH_DEPTH: usize = 10;

const KEY_COMMAND: u64 = 1;
const KEY_PATH: u64 = 2;
const KEY_STATUS: u64 = 1;
const KEY_PUBLIC_KEY: u64 = 2;
const KEY_ADDRESS: u64 = 3;
const KEY_CHAIN_CODE: u64 = 4;
const KEY_VERSION: u64 = 5;
const KEY_MESSAGE: u64 = 6;
/// Opaque bytes: a message of the two-party signing protocol (`mpc`).
const KEY_BYTES: u64 = 8;
/// In a two-party signing request: the data, or the party number (key 2), and
/// a list of further byte strings (key 3).
const KEY_DATA: u64 = 2;
const KEY_PARTS: u64 = 3;
/// In a key generation request: how many parties the key is split between.
const KEY_TOTAL: u64 = 4;
/// In a signing request: 1 to sign for the key's Taproot output key (BIP-341, no script path).
const KEY_TAPROOT: u64 = 5;
/// In a reply: a list of byte strings, one per other party.
const KEY_PARTS_OUT: u64 = 9;
/// With sign step 1: what the message is the SHA-256 of, for a board that
/// shows what it signs. A board without a screen ignores it.
const KEY_SHOWN: u64 = 10;
/// 1 for the board's next key instead of the one in use: with the last key generation step, to
/// store the new share beside the current one; with status, signing and combining, to use it.
const KEY_NEXT: u64 = 11;

const CMD_GET_ADDRESS: u64 = 1;
const CMD_GET_VERSION: u64 = 2;
/// Development aid: what the approval sensor reads right now.
const CMD_PROBE_CONFIRM: u64 = 3;
/// Development aid: restart the chip, which lands in the bootloader.
const CMD_REBOOT: u64 = 4;
/// Development aid: which of the two processes can reach the keystore.
const CMD_STATUS: u64 = 5;
/// Two-party signing (`mpc`): what share this board holds.
pub const CMD_MPC_STATUS: u64 = 16;
pub const CMD_MPC_KEYGEN_1: u64 = 17;
pub const CMD_MPC_KEYGEN_2: u64 = 18;
pub const CMD_MPC_KEYGEN_3: u64 = 19;
pub const CMD_MPC_SIGN_1: u64 = 20;
pub const CMD_MPC_SIGN_2: u64 = 21;
/// Public arithmetic done for the host: build the package both boards sign.
pub const CMD_MPC_PACKAGE: u64 = 22;
/// Public arithmetic done for the host: combine the two signature shares.
pub const CMD_MPC_COMBINE: u64 = 23;
/// Make the next key the one in use, and erase the share of the key that was.
pub const CMD_MPC_USE_NEXT: u64 = 24;
/// Longest byte string accepted in a two-party signing request.
pub const MAX_MPC_DATA: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    UserRejected = 1,
    InvalidRequest = 2,
    Unsupported = 3,
    Busy = 4,
    Internal = 5,
    /// The device is not set up, or was reset after too many wrong PINs.
    NotReady = 6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    GetAddress(DerivationPath),
    GetVersion,
    ProbeConfirm,
    Reboot,
    Status,
    Mpc(MpcRequest),
}

/// A request of the two-party signing protocol: a command, and what it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MpcRequest {
    pub command: u64,
    /// The party number, for the first key generation step.
    pub id: Option<u64>,
    /// How many parties the key is split between, for the first key generation step.
    pub total: Option<u64>,
    /// Sign for the key's Taproot output key (BIP-341 key path, no scripts)
    /// instead of the key itself.
    pub taproot: bool,
    pub data: Vec<u8>,
    pub parts: Vec<Vec<u8>>,
    /// With sign step 1: what `data` is the SHA-256 of, to be shown.
    pub shown: Vec<u8>,
    /// The board's next key, not the one in use.
    pub next: bool,
}

fn decode_mpc(command: u64, map: &[(Value, Value)]) -> Result<MpcRequest, ErrorCode> {
    let small = |b: &Vec<u8>| b.len() <= MAX_MPC_DATA;
    let (id, data) = match get(map, KEY_DATA) {
        None => (None, Vec::new()),
        Some(Value::Bytes(b)) if small(b) => (None, b.clone()),
        Some(v @ Value::Integer(_)) => (as_u64(v), Vec::new()),
        Some(_) => return Err(ErrorCode::InvalidRequest),
    };
    let parts = match get(map, KEY_PARTS) {
        None => Vec::new(),
        Some(Value::Array(items)) if items.len() <= 4 => items
            .iter()
            .map(|v| match v {
                Value::Bytes(b) if small(b) => Ok(b.clone()),
                _ => Err(ErrorCode::InvalidRequest),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(ErrorCode::InvalidRequest),
    };
    let total = match get(map, KEY_TOTAL) {
        None => None,
        Some(v) => Some(as_u64(v).ok_or(ErrorCode::InvalidRequest)?),
    };
    let taproot = match get(map, KEY_TAPROOT).map(as_u64) {
        None | Some(Some(0)) => false,
        Some(Some(1)) => true,
        Some(_) => return Err(ErrorCode::InvalidRequest),
    };
    let shown = match get(map, KEY_SHOWN) {
        None => Vec::new(),
        Some(Value::Bytes(b)) if small(b) => b.clone(),
        Some(_) => return Err(ErrorCode::InvalidRequest),
    };
    let next = match get(map, KEY_NEXT).map(as_u64) {
        None | Some(Some(0)) => false,
        Some(Some(1)) => true,
        Some(_) => return Err(ErrorCode::InvalidRequest),
    };
    Ok(MpcRequest { command, id, total, taproot, data, parts, shown, next })
}

/// `length || type || message`.
pub fn encode_frame(ty: u8, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + message.len());
    out.extend_from_slice(&(message.len() as u32 + 1).to_be_bytes());
    out.push(ty);
    out.extend_from_slice(message);
    out
}

/// Value of the length prefix: the number of bytes (`type || message`) that
/// follow it. Errors if it is 0 or above [`MAX_LEN`].
pub fn frame_len(prefix: [u8; 4]) -> Result<usize, ErrorCode> {
    match u32::from_be_bytes(prefix) as usize {
        0 => Err(ErrorCode::InvalidRequest),
        n if n > MAX_LEN => Err(ErrorCode::InvalidRequest),
        n => Ok(n),
    }
}

/// Split `type || message`.
pub fn split_body(body: &[u8]) -> Result<(u8, &[u8]), ErrorCode> {
    match body.split_first() {
        Some((&ty, msg)) => Ok((ty, msg)),
        None => Err(ErrorCode::InvalidRequest),
    }
}

fn int(n: u64) -> Value {
    Value::Integer(Integer::from(n))
}

fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => u64::try_from(*i).ok(),
        Value::Tag(_, inner) => as_u64(inner),
        _ => None,
    }
}

fn get(map: &[(Value, Value)], key: u64) -> Option<&Value> {
    map.iter().find(|(k, _)| as_u64(k) == Some(key)).map(|(_, v)| v)
}

/// Decode a custom-CBOR request.
pub fn decode_request(message: &[u8]) -> Result<Request, ErrorCode> {
    let value: Value = ciborium::from_reader(message).map_err(|_| ErrorCode::InvalidRequest)?;
    let Value::Map(map) = value else { return Err(ErrorCode::InvalidRequest) };
    match get(&map, KEY_COMMAND).and_then(as_u64) {
        Some(CMD_GET_ADDRESS) => {
            let path = get(&map, KEY_PATH).ok_or(ErrorCode::InvalidRequest)?;
            let path = signer_decoding::decode_keypath(path).map_err(|_| ErrorCode::InvalidRequest)?;
            if path.components.len() > MAX_PATH_DEPTH {
                return Err(ErrorCode::InvalidRequest);
            }
            Ok(Request::GetAddress(path))
        }
        Some(CMD_GET_VERSION) => Ok(Request::GetVersion),
        Some(CMD_PROBE_CONFIRM) => Ok(Request::ProbeConfirm),
        Some(CMD_REBOOT) => Ok(Request::Reboot),
        Some(CMD_STATUS) => Ok(Request::Status),
        Some(c @ CMD_MPC_STATUS..=CMD_MPC_USE_NEXT) => decode_mpc(c, &map).map(Request::Mpc),
        Some(_) => Err(ErrorCode::Unsupported),
        None => Err(ErrorCode::InvalidRequest),
    }
}

fn encode(entries: Vec<(Value, Value)>) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(entries), &mut out).expect("CBOR into a Vec cannot fail");
    out
}

pub fn address_response(public_key: &[u8; 65], address: &str, chain_code: &[u8; 32]) -> Vec<u8> {
    encode(vec![
        (int(KEY_STATUS), int(0)),
        (int(KEY_PUBLIC_KEY), Value::Bytes(public_key.to_vec())),
        (int(KEY_ADDRESS), Value::Text(address.into())),
        (int(KEY_CHAIN_CODE), Value::Bytes(chain_code.to_vec())),
    ])
}

pub fn version_response(version: &str) -> Vec<u8> {
    encode(vec![(int(KEY_STATUS), int(0)), (int(KEY_VERSION), Value::Text(version.into()))])
}

/// A successful reply that is only text (probe-confirm).
pub fn message_response(message: &str) -> Vec<u8> {
    encode(vec![(int(KEY_STATUS), int(0)), (int(KEY_MESSAGE), Value::Text(message.into()))])
}

/// A successful reply that carries bytes (two-party signing).
pub fn bytes_response(data: &[u8]) -> Vec<u8> {
    encode(vec![(int(KEY_STATUS), int(0)), (int(KEY_BYTES), Value::Bytes(data.to_vec()))])
}

/// A successful reply that carries a list of byte strings (key generation).
pub fn parts_response(parts: &[Vec<u8>]) -> Vec<u8> {
    let items = parts.iter().map(|p| Value::Bytes(p.clone())).collect();
    encode(vec![(int(KEY_STATUS), int(0)), (int(KEY_PARTS_OUT), Value::Array(items))])
}

/// A successful reply with a line of text and bytes (two-party signing status).
pub fn text_and_bytes_response(message: &str, data: &[u8]) -> Vec<u8> {
    encode(vec![
        (int(KEY_STATUS), int(0)),
        (int(KEY_MESSAGE), Value::Text(message.into())),
        (int(KEY_BYTES), Value::Bytes(data.to_vec())),
    ])
}

/// The text of a message-response held in a response frame, if that is what it is.
pub fn message_of(frame: &[u8]) -> Option<String> {
    let cbor = frame.get(5..).filter(|_| frame.get(4) == Some(&TYPE_CUSTOM))?;
    let Value::Map(map) = ciborium::from_reader(cbor).ok()? else { return None };
    if get(&map, KEY_STATUS).and_then(as_u64) != Some(0) {
        return None;
    }
    get(&map, KEY_MESSAGE)?.as_text().map(str::to_owned)
}

pub fn error_response(code: ErrorCode, message: &str) -> Vec<u8> {
    let mut entries = vec![(int(KEY_STATUS), int(code as u64))];
    if !message.is_empty() {
        entries.push((int(KEY_MESSAGE), Value::Text(message.into())));
    }
    encode(entries)
}

#[cfg_attr(not(target_os = "xous"), allow(dead_code))] // HID: device builds
/// Cut a frame into 64-byte HID reports, zero-padding the last one.
pub fn to_reports(frame: &[u8]) -> Vec<[u8; 64]> {
    frame
        .chunks(64)
        .map(|c| {
            let mut r = [0u8; 64];
            r[..c.len()].copy_from_slice(c);
            r
        })
        .collect()
}

#[cfg_attr(not(target_os = "xous"), allow(dead_code))] // HID: device builds
/// Reassembles a frame from 64-byte HID reports.
#[derive(Default)]
pub struct Reassembler {
    buf: Vec<u8>,
    need: Option<usize>,
}

#[cfg_attr(not(target_os = "xous"), allow(dead_code))] // HID: device builds
pub enum Assembled {
    /// More reports are needed.
    Pending,
    /// A whole `type || message` body.
    Body(Vec<u8>),
    /// The length prefix was invalid; the rest of the transfer can't be
    /// delimited, so the reassembler starts over with the next report.
    Invalid,
}

#[cfg_attr(not(target_os = "xous"), allow(dead_code))] // HID: device builds
impl Reassembler {
    pub fn push(&mut self, report: &[u8; 64]) -> Assembled {
        self.buf.extend_from_slice(report);
        if self.need.is_none() {
            let prefix = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
            match frame_len(prefix) {
                Ok(n) => self.need = Some(n),
                Err(_) => {
                    self.buf.clear();
                    return Assembled::Invalid;
                }
            }
        }
        let n = self.need.unwrap();
        if self.buf.len() < 4 + n {
            return Assembled::Pending;
        }
        // padding after the frame is discarded
        let body = self.buf[4..4 + n].to_vec();
        self.buf.clear();
        self.need = None;
        Assembled::Body(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypath(components: &[(u64, bool)], tagged: bool) -> Value {
        let comps = components.iter().flat_map(|&(i, h)| [int(i), Value::Bool(h)]).collect();
        let map = Value::Map(vec![(int(1), Value::Array(comps))]);
        if tagged { Value::Tag(304, Box::new(map)) } else { map }
    }

    fn request(entries: Vec<(Value, Value)>) -> Vec<u8> {
        encode(entries)
    }

    #[test]
    fn frames_round_trip() {
        let f = encode_frame(TYPE_CUSTOM, &[0xA1, 0x01, 0x02]);
        assert_eq!(f, [0, 0, 0, 4, 2, 0xA1, 0x01, 0x02]);
        assert_eq!(frame_len([0, 0, 0, 4]), Ok(4));
        assert_eq!(split_body(&f[4..]), Ok((TYPE_CUSTOM, &[0xA1, 0x01, 0x02][..])));
        assert!(frame_len([0, 0, 0, 0]).is_err());
        assert!(frame_len((MAX_LEN as u32 + 1).to_be_bytes()).is_err());
        assert!(split_body(&[]).is_err());
    }

    #[test]
    fn decodes_requests() {
        let path = [(44, true), (60, true), (0, true), (0, false), (0, false)];
        for tagged in [true, false] {
            let r = request(vec![(int(1), int(1)), (int(2), keypath(&path, tagged))]);
            match decode_request(&r).unwrap() {
                Request::GetAddress(p) => assert_eq!(p.to_string(), "m/44'/60'/0'/0/0"),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(decode_request(&request(vec![(int(1), int(2))])), Ok(Request::GetVersion));
        assert_eq!(decode_request(&request(vec![(int(1), int(9))])), Err(ErrorCode::Unsupported));
        let r = request(vec![(int(1), int(17)), (int(2), int(2)), (int(4), int(3))]);
        let want = MpcRequest { command: 17, id: Some(2), total: Some(3), taproot: false, data: vec![], parts: vec![], shown: vec![], next: false };
        assert_eq!(decode_request(&r), Ok(Request::Mpc(want)));
        let parts = Value::Array(vec![Value::Bytes(vec![1]), Value::Bytes(vec![2, 3])]);
        let r = request(vec![(int(1), int(23)), (int(2), Value::Bytes(vec![9])), (int(3), parts), (int(5), int(1))]);
        let want = MpcRequest { command: 23, id: None, total: None, taproot: true, data: vec![9], parts: vec![vec![1], vec![2, 3]], shown: vec![], next: false };
        assert_eq!(decode_request(&r), Ok(Request::Mpc(want)));
        // the next key: with a command that uses it, and the command that puts it in use
        let r = request(vec![(int(1), int(20)), (int(2), Value::Bytes(vec![9])), (int(11), int(1))]);
        let want = MpcRequest { command: 20, id: None, total: None, taproot: false, data: vec![9], parts: vec![], shown: vec![], next: true };
        assert_eq!(decode_request(&r), Ok(Request::Mpc(want)));
        let r = request(vec![(int(1), int(24))]);
        let want = MpcRequest { command: 24, id: None, total: None, taproot: false, data: vec![], parts: vec![], shown: vec![], next: false };
        assert_eq!(decode_request(&r), Ok(Request::Mpc(want)));
        let r = request(vec![(int(1), int(20)), (int(2), Value::Bytes(vec![9])), (int(11), int(2))]);
        assert_eq!(decode_request(&r), Err(ErrorCode::InvalidRequest));
        let r = request(vec![(int(1), int(20)), (int(2), Value::Bytes(vec![0; MAX_MPC_DATA + 1]))]);
        assert_eq!(decode_request(&r), Err(ErrorCode::InvalidRequest));
        let r = request(vec![(int(1), int(22)), (int(3), Value::Array(vec![int(1)]))]);
        assert_eq!(decode_request(&r), Err(ErrorCode::InvalidRequest));
        assert_eq!(decode_request(&request(vec![(int(1), int(1))])), Err(ErrorCode::InvalidRequest));
        assert_eq!(decode_request(&[0xff, 0x00]), Err(ErrorCode::InvalidRequest));
        let deep: Vec<(u64, bool)> = (0..11).map(|i| (i, false)).collect();
        let r = request(vec![(int(1), int(1)), (int(2), keypath(&deep, true))]);
        assert_eq!(decode_request(&r), Err(ErrorCode::InvalidRequest));
    }

    #[test]
    fn encodes_responses() {
        let r: Value = ciborium::from_reader(&version_response("0.1.0")[..]).unwrap();
        assert_eq!(r, Value::Map(vec![(int(1), int(0)), (int(5), Value::Text("0.1.0".into()))]));
        let r: Value = ciborium::from_reader(&error_response(ErrorCode::UserRejected, "")[..]).unwrap();
        assert_eq!(r, Value::Map(vec![(int(1), int(1))]));
        let a = address_response(&[4u8; 65], "0xAb", &[7u8; 32]);
        let Value::Map(m) = ciborium::from_reader(&a[..]).unwrap() else { panic!() };
        assert_eq!(get(&m, 2), Some(&Value::Bytes(vec![4u8; 65])));
        assert_eq!(get(&m, 3), Some(&Value::Text("0xAb".into())));
        assert_eq!(get(&m, 4), Some(&Value::Bytes(vec![7u8; 32])));
    }

    #[test]
    fn hid_reports_round_trip() {
        for len in [1usize, 59, 60, 61, 200] {
            let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let frame = encode_frame(TYPE_CUSTOM, &msg);
            let reports = to_reports(&frame);
            assert_eq!(reports.len(), frame.len().div_ceil(64));
            let mut r = Reassembler::default();
            let mut out = None;
            for (i, rep) in reports.iter().enumerate() {
                match r.push(rep) {
                    Assembled::Pending => assert!(i + 1 < reports.len()),
                    Assembled::Body(b) => out = Some(b),
                    Assembled::Invalid => panic!(),
                }
            }
            let body = out.unwrap();
            assert_eq!(split_body(&body).unwrap(), (TYPE_CUSTOM, &msg[..]));
        }
        let mut r = Reassembler::default();
        assert!(matches!(r.push(&[0xffu8; 64]), Assembled::Invalid));
    }
}
