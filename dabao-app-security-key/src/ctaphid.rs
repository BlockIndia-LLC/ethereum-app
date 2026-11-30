//! CTAPHID: how FIDO messages are cut into 64-byte USB HID reports.
//!
//! A message starts with an initialization packet
//!   channel (4) || command | 0x80 (1) || length (2, big-endian) || data (57)
//! and goes on with continuation packets
//!   channel (4) || sequence 0..127 (1) || data (59)
//! This module only does that framing and the channel bookkeeping; it knows
//! nothing about keys.
use std::time::{Duration, Instant};

pub const REPORT: usize = 64;
pub type Report = [u8; REPORT];

pub const CMD_PING: u8 = 0x01;
pub const CMD_MSG: u8 = 0x03;
pub const CMD_LOCK: u8 = 0x04;
pub const CMD_INIT: u8 = 0x06;
pub const CMD_WINK: u8 = 0x08;
pub const CMD_CBOR: u8 = 0x10;
pub const CMD_CANCEL: u8 = 0x11;
pub const CMD_ERROR: u8 = 0x3F;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_MSG_TIMEOUT: u8 = 0x05;
pub const ERR_CHANNEL_BUSY: u8 = 0x06;
pub const ERR_INVALID_CHANNEL: u8 = 0x0B;

const BROADCAST: u32 = 0xFFFF_FFFF;
/// Largest message: one initialization packet and 128 continuation packets.
pub const MAX_MESSAGE: usize = 57 + 128 * 59;
/// A message whose packets stop coming is dropped after this long.
const MESSAGE_TIMEOUT: Duration = Duration::from_millis(1000);

/// CTAPHID protocol version, and this device's version and capabilities, as
/// sent in the INIT reply. No capability bit is set: no CBOR (so a host uses
/// U2F messages), no wink.
const INIT_TAIL: [u8; 5] = [2, 0, 1, 0, 0x00];

/// What one incoming report led to.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// More packets are needed, or the packet was ignored.
    Nothing,
    /// Reports to send back at once (INIT reply, an error).
    Reply(Vec<Report>),
    /// A whole message for the application.
    Message { channel: u32, command: u8, data: Vec<u8> },
}

struct Partial {
    channel: u32,
    command: u8,
    total: usize,
    data: Vec<u8>,
    next_seq: u8,
    last: Instant,
}

pub struct Hid {
    next_channel: u32,
    partial: Option<Partial>,
}

impl Default for Hid {
    fn default() -> Self {
        Hid { next_channel: 1, partial: None }
    }
}

/// Cut a reply into reports.
pub fn frame(channel: u32, command: u8, payload: &[u8]) -> Vec<Report> {
    let payload = &payload[..payload.len().min(MAX_MESSAGE)];
    let mut first = [0u8; REPORT];
    first[..4].copy_from_slice(&channel.to_be_bytes());
    first[4] = command | 0x80;
    first[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let n = payload.len().min(57);
    first[7..7 + n].copy_from_slice(&payload[..n]);
    let mut out = vec![first];
    for (seq, chunk) in payload[n..].chunks(59).enumerate() {
        let mut r = [0u8; REPORT];
        r[..4].copy_from_slice(&channel.to_be_bytes());
        r[4] = seq as u8;
        r[5..5 + chunk.len()].copy_from_slice(chunk);
        out.push(r);
    }
    out
}

pub fn error(channel: u32, code: u8) -> Vec<Report> {
    frame(channel, CMD_ERROR, &[code])
}

impl Hid {
    /// Take one report from the host.
    pub fn feed(&mut self, report: &Report) -> Event {
        let channel = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        if self.partial.as_ref().is_some_and(|p| p.last.elapsed() > MESSAGE_TIMEOUT) {
            self.partial = None;
        }
        if report[4] & 0x80 == 0 {
            return self.continuation(channel, report);
        }
        let command = report[4] & 0x7F;
        let total = u16::from_be_bytes([report[5], report[6]]) as usize;
        if channel == 0 {
            return Event::Reply(error(channel, ERR_INVALID_CHANNEL));
        }
        if command == CMD_INIT {
            return self.init(channel, total, report);
        }
        if channel == BROADCAST {
            return Event::Reply(error(channel, ERR_INVALID_CHANNEL));
        }
        if let Some(p) = &self.partial {
            // one message at a time: another channel is told to wait, and a new
            // message on the same channel is out of sequence
            let code = if p.channel == channel { ERR_INVALID_SEQ } else { ERR_CHANNEL_BUSY };
            if p.channel == channel {
                self.partial = None;
            }
            return Event::Reply(error(channel, code));
        }
        if total > MAX_MESSAGE {
            return Event::Reply(error(channel, ERR_INVALID_LEN));
        }
        let n = total.min(57);
        let data = report[7..7 + n].to_vec();
        if data.len() == total {
            return Event::Message { channel, command, data };
        }
        self.partial = Some(Partial { channel, command, total, data, next_seq: 0, last: Instant::now() });
        Event::Nothing
    }

    fn init(&mut self, channel: u32, total: usize, report: &Report) -> Event {
        if total != 8 {
            return Event::Reply(error(channel, ERR_INVALID_LEN));
        }
        // INIT on a channel that has a message under way abandons that message
        if self.partial.as_ref().is_some_and(|p| p.channel == channel) {
            self.partial = None;
        }
        let assigned = if channel == BROADCAST {
            let c = self.next_channel;
            // never 0 and never the broadcast channel
            self.next_channel = if c >= BROADCAST - 1 { 1 } else { c + 1 };
            c
        } else {
            channel
        };
        let mut payload = [0u8; 17];
        payload[..8].copy_from_slice(&report[7..15]);
        payload[8..12].copy_from_slice(&assigned.to_be_bytes());
        payload[12..].copy_from_slice(&INIT_TAIL);
        Event::Reply(frame(channel, CMD_INIT, &payload))
    }

    fn continuation(&mut self, channel: u32, report: &Report) -> Event {
        let Some(p) = self.partial.as_mut() else { return Event::Nothing };
        if p.channel != channel {
            return Event::Reply(error(channel, ERR_CHANNEL_BUSY));
        }
        if report[4] != p.next_seq {
            self.partial = None;
            return Event::Reply(error(channel, ERR_INVALID_SEQ));
        }
        let n = (p.total - p.data.len()).min(59);
        p.data.extend_from_slice(&report[5..5 + n]);
        p.next_seq += 1;
        p.last = Instant::now();
        if p.data.len() < p.total {
            return Event::Nothing;
        }
        let p = self.partial.take().unwrap();
        Event::Message { channel: p.channel, command: p.command, data: p.data }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_packet(channel: u32, command: u8, total: usize, data: &[u8]) -> Report {
        let mut r = [0u8; REPORT];
        r[..4].copy_from_slice(&channel.to_be_bytes());
        r[4] = command | 0x80;
        r[5..7].copy_from_slice(&(total as u16).to_be_bytes());
        r[7..7 + data.len()].copy_from_slice(data);
        r
    }

    fn open(hid: &mut Hid) -> u32 {
        let Event::Reply(r) = hid.feed(&init_packet(BROADCAST, CMD_INIT, 8, &[1, 2, 3, 4, 5, 6, 7, 8])) else {
            panic!("no INIT reply")
        };
        assert_eq!(r.len(), 1);
        assert_eq!(&r[0][..7], &[0xFF, 0xFF, 0xFF, 0xFF, 0x86, 0, 17]);
        assert_eq!(&r[0][7..15], &[1, 2, 3, 4, 5, 6, 7, 8], "nonce echoed");
        assert_eq!(&r[0][19..24], &INIT_TAIL);
        u32::from_be_bytes(r[0][15..19].try_into().unwrap())
    }

    #[test]
    fn init_assigns_distinct_channels() {
        let mut hid = Hid::default();
        let (a, b) = (open(&mut hid), open(&mut hid));
        assert!(a != b && a != 0 && a != BROADCAST && b != 0 && b != BROADCAST);
    }

    #[test]
    fn messages_round_trip_through_frames() {
        let mut hid = Hid::default();
        let channel = open(&mut hid);
        for len in [0usize, 1, 57, 58, 116, 117, 400, MAX_MESSAGE] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let reports = frame(channel, CMD_MSG, &msg);
            let mut got = Event::Nothing;
            for (i, r) in reports.iter().enumerate() {
                got = hid.feed(r);
                assert_eq!(got == Event::Nothing, i + 1 < reports.len(), "len {len}, report {i}");
            }
            assert_eq!(got, Event::Message { channel, command: CMD_MSG, data: msg }, "len {len}");
        }
    }

    #[test]
    fn errors() {
        let mut hid = Hid::default();
        let channel = open(&mut hid);
        let code = |e: Event| match e {
            Event::Reply(r) => {
                assert_eq!(r[0][4], 0xBF);
                r[0][7]
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(code(hid.feed(&init_packet(0, CMD_PING, 0, &[]))), ERR_INVALID_CHANNEL);
        assert_eq!(code(hid.feed(&init_packet(BROADCAST, CMD_PING, 0, &[]))), ERR_INVALID_CHANNEL);
        assert_eq!(code(hid.feed(&init_packet(channel, CMD_MSG, MAX_MESSAGE + 1, &[]))), ERR_INVALID_LEN);
        // a message under way: another channel is busy, a wrong sequence number ends it
        assert_eq!(hid.feed(&init_packet(channel, CMD_MSG, 100, &[0; 57])), Event::Nothing);
        assert_eq!(code(hid.feed(&init_packet(channel + 1, CMD_PING, 0, &[]))), ERR_CHANNEL_BUSY);
        let mut cont = [0u8; REPORT];
        cont[..4].copy_from_slice(&channel.to_be_bytes());
        cont[4] = 1;
        assert_eq!(code(hid.feed(&cont)), ERR_INVALID_SEQ);
        // a stray continuation packet is ignored
        assert_eq!(hid.feed(&cont), Event::Nothing);
        // INIT on the channel of a message under way abandons it and keeps the channel
        assert_eq!(hid.feed(&init_packet(channel, CMD_MSG, 100, &[0; 57])), Event::Nothing);
        let Event::Reply(r) = hid.feed(&init_packet(channel, CMD_INIT, 8, &[9; 8])) else { panic!() };
        assert_eq!(u32::from_be_bytes(r[0][15..19].try_into().unwrap()), channel);
        assert!(matches!(hid.feed(&init_packet(channel, CMD_PING, 1, &[5])), Event::Message { .. }));
    }
}
