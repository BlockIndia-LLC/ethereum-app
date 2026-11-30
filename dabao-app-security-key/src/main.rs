//! The front desk: the process that talks to the host.
//!
//! It takes FIDO HID reports from USB (or, in the emulator, 64-byte reports
//! from a TCP socket), puts messages together, answers the framing-level
//! commands itself, and hands each U2F command to the approver, which holds
//! the secret and the touch pad. Nothing in this process can sign or decide
//! that the pad was touched.
//!
//! On the board it also answers a few commands on the USB serial port (see
//! `console`), since a FIDO device can't be opened by ordinary programs.
use std::collections::VecDeque;
use std::sync::Mutex;

use security_key::ctaphid::{self, Event, Hid, Report};
use security_key::{ipc, VERSION};

/// The last things that happened, for the serial console's `log`.
static NOTES: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
const NOTES_KEPT: usize = 60;

fn note(text: String) {
    log::info!("{text}");
    let mut notes = NOTES.lock().unwrap();
    if notes.len() == NOTES_KEPT {
        notes.pop_front();
    }
    notes.push_back(text);
}

/// A U2F command in a few words, without its contents.
fn describe(apdu: &[u8]) -> String {
    let what = match apdu.get(1) {
        Some(1) => "register",
        Some(2) => match apdu.get(2) {
            Some(7) => "check a key handle",
            _ => "authenticate",
        },
        Some(3) => "version",
        _ => "unknown command",
    };
    format!("{what} ({} bytes)", apdu.len())
}

fn outcome(reply: &[u8]) -> &'static str {
    match reply {
        [.., 0x90, 0x00] => "done",
        [0x69, 0x85] => "waiting for a touch",
        [0x6A, 0x80] => "not this key's handle",
        [0x6F, 0x00] => "internal error",
        _ => "refused",
    }
}

struct Front {
    hid: Hid,
    approver: ipc::Approver,
    /// The last line noted, so that a host asking the same thing many times a
    /// second while it waits for a touch fills the log with one line.
    last: String,
}

impl Front {
    /// Take one report from the host; returns the reports to send back.
    fn report(&mut self, report: &Report) -> Vec<Report> {
        let (channel, command, data) = match self.hid.feed(report) {
            Event::Nothing => return Vec::new(),
            Event::Reply(reports) => return reports,
            Event::Message { channel, command, data } => (channel, command, data),
        };
        match command {
            ctaphid::CMD_PING => ctaphid::frame(channel, command, &data),
            ctaphid::CMD_LOCK => ctaphid::frame(channel, command, &[]),
            // nothing was under way: the cancel is ignored, as the standard says
            ctaphid::CMD_CANCEL => Vec::new(),
            ctaphid::CMD_MSG => {
                let reply = self.approver.call(ipc::KIND_U2F, &data).unwrap_or_else(|why| {
                    note(format!("command not answered: {why}"));
                    security_key::u2f::SW_INTERNAL.to_be_bytes().to_vec()
                });
                let line = format!("{}: {}", describe(&data), outcome(&reply));
                if line != self.last {
                    note(line.clone());
                    self.last = line;
                }
                ctaphid::frame(channel, command, &reply)
            }
            // CBOR (FIDO2) and wink are not offered, and the INIT reply says so
            _ => {
                note(format!("unsupported CTAPHID command 0x{command:02x}"));
                ctaphid::error(channel, ctaphid::ERR_INVALID_CMD)
            }
        }
    }
}

/// Try what a front desk that had been taken over would try: a connection to
/// the keystore, where the secret is. Run once the approver is up, so the
/// approver has made its own connection first.
#[cfg(target_os = "xous")]
fn try_keystore() -> &'static str {
    let Ok(xns) = xous_names::XousNames::new() else { return "can't reach xous-names" };
    match xns.request_connection(keystore_api::SERVER_NAME_KEYS) {
        Err(_) => "the keystore refused a connection",
        Ok(_) => "the keystore ACCEPTED a connection (it is open to every process)",
    }
}

/// The serial console. One command per line; every reply line starts with
/// `KEY ` and a reply ends with `KEY done`.
///
///   ver      this program's version
///   status   what each process found at boot, and what the touch pad reads
///   log      the last things that happened
///   reboot   restart the chip into its bootloader
#[cfg(target_os = "xous")]
mod console {
    use std::time::Duration;

    use super::*;

    fn say(usb: &usb_bao1x::UsbHid, line: &str) {
        let text = format!("KEY {line}\r\n");
        let mut rest = text.as_bytes();
        let mut tries = 0;
        while !rest.is_empty() && tries < 50 {
            match usb.serial_send(rest) {
                Ok(n) if n > 0 => rest = &rest[n..],
                _ => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        usb.serial_flush().ok();
    }

    fn reboot(usb: &usb_bao1x::UsbHid) {
        let susres =
            xous_names::XousNames::new().ok().and_then(|xns| xous_api_susres::Susres::new_without_hook(&xns).ok());
        match susres {
            Some(s) => {
                say(usb, "rebooting");
                say(usb, "done");
                std::thread::sleep(Duration::from_millis(300));
                s.reboot(true).ok();
            }
            None => say(usb, "no reboot service"),
        }
    }

    pub fn run(approver: ipc::Approver, keystore: &'static str) -> ! {
        let usb = usb_bao1x::UsbHid::new();
        loop {
            let line = usb.serial_wait_ascii(Some('\n'));
            match line.trim() {
                "" => continue,
                "ver" => say(&usb, &format!("security key {VERSION}")),
                "status" => {
                    say(&usb, &format!("front desk {VERSION}: {keystore}"));
                    match approver.call(ipc::KIND_STATUS, &[]) {
                        Ok(text) => say(&usb, &String::from_utf8_lossy(&text)),
                        Err(why) => say(&usb, &format!("approver: {why}")),
                    }
                }
                "log" => {
                    let notes: Vec<String> = NOTES.lock().unwrap().iter().cloned().collect();
                    for n in notes {
                        say(&usb, &format!("log {n}"));
                    }
                }
                "reboot" => {
                    reboot(&usb);
                    continue;
                }
                _ => say(&usb, "commands: ver, status, log, reboot"),
            }
            say(&usb, "done");
        }
    }
}

/// Time left between two reports of one reply, for the host to collect the
/// first: several of its polling intervals.
#[cfg(target_os = "xous")]
const REPORT_GAP: std::time::Duration = std::time::Duration::from_millis(20);

#[cfg(target_os = "xous")]
fn serve(mut front: Front) -> ! {
    let usb = usb_bao1x::UsbHid::new();
    loop {
        let report = match usb.u2f_wait_incoming() {
            Ok(r) => r.packet,
            Err(e) => {
                log::warn!("FIDO receive: {e:?}");
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
        };
        for (i, packet) in front.report(&report).into_iter().enumerate() {
            // The USB service hands a report to the endpoint without checking
            // that the one before has left, and drops it if it hasn't. A reply
            // of many reports (a registration is 14) has to be paced, or the
            // host gets a message with holes in it.
            if i > 0 {
                std::thread::sleep(REPORT_GAP);
            }
            if let Err(e) = usb.u2f_send(usb_bao1x::RawFidoReport { packet }) {
                note(format!("FIDO send: {e:?}"));
                break;
            }
        }
    }
}

/// Emulator: a TCP socket carrying 64-byte reports in both directions, on
/// 127.0.0.1 port `U2F_KEY_PORT` (default 7610).
#[cfg(not(target_os = "xous"))]
fn serve(mut front: Front) -> ! {
    use std::io::{Read, Write};
    let port: u16 = std::env::var("U2F_KEY_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(7610);
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).expect("can't bind the emulator socket");
    log::info!("emulator transport: listening on 127.0.0.1:{port}");
    loop {
        let Ok((mut stream, peer)) = listener.accept() else { continue };
        log::info!("host connected from {peer}");
        let mut report = [0u8; ctaphid::REPORT];
        'host: while stream.read_exact(&mut report).is_ok() {
            for packet in front.report(&report) {
                if stream.write_all(&packet).is_err() {
                    break 'host;
                }
            }
        }
        log::info!("host disconnected");
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("u2f-key front desk {VERSION}, PID {}", xous::process::id());
    let approver = ipc::Approver::connect();
    note(format!("front desk {VERSION} connected to the approver"));
    #[cfg(target_os = "xous")]
    {
        let keystore = try_keystore();
        note(format!("front desk: {keystore}"));
        std::thread::spawn(move || console::run(approver, keystore));
    }
    serve(Front { hid: Hid::default(), approver, last: String::new() })
}
