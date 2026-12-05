//! A party in software, for tests on a computer: it answers the same `mpc`
//! requests as a board, keeps its share in a plain file and approves by
//! itself. Not for a real key: the file is not protected, and nobody is asked.
//!
//! `mpc-party <share file>`: each line read is one request (the custom-CBOR
//! message, as hex); each line written is the reply, as hex.

#[cfg(not(target_os = "xous"))]
mod host {
    use std::io::{BufRead, Write};
    use std::path::PathBuf;
    use std::time::Duration;

    use eth_burner::confirm::{Confirm, Decision};
    use eth_burner::mpc::Mpc;
    use eth_burner::protocol::{self, ErrorCode, Request};
    use eth_burner::signer::store::{Slot, Slots};

    struct File(PathBuf);

    impl Slots for File {
        fn read(&mut self, i: usize) -> Option<Slot> {
            match std::fs::read(&self.0) {
                Ok(d) if d.len() >= 32 * i + 32 => d[32 * i..32 * i + 32].try_into().ok(),
                _ => Some([0; 32]),
            }
        }

        fn write(&mut self, i: usize, data: &Slot) -> bool {
            let mut d = std::fs::read(&self.0).unwrap_or_default();
            if d.len() < 32 * i + 32 {
                d.resize(32 * i + 32, 0);
            }
            d[32 * i..32 * i + 32].copy_from_slice(data);
            std::fs::write(&self.0, d).is_ok()
        }
    }

    struct Always;

    impl Confirm for Always {
        fn how(&self) -> &'static str { "nothing: a software party approves by itself" }

        fn timeout(&self) -> Duration { Duration::from_secs(0) }

        fn confirm(&mut self) -> Decision { Decision::Approved }

        fn probe(&mut self) -> String { String::new() }
    }

    fn unhex(line: &str) -> Option<Vec<u8>> {
        let line = line.trim();
        if line.len() % 2 != 0 {
            return None;
        }
        (0..line.len()).step_by(2).map(|i| u8::from_str_radix(line.get(i..i + 2)?, 16).ok()).collect()
    }

    pub fn main() {
        let Some(path) = std::env::args_os().nth(1) else {
            eprintln!("usage: mpc-party <share file>");
            std::process::exit(2);
        };
        let (mut slots, mut mpc) = (File(path.into()), Mpc::default());
        let out = std::io::stdout();
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let reply = match unhex(&line).map(|m| protocol::decode_request(&m)) {
                Some(Ok(Request::Mpc(req))) => mpc.request(&req, &mut slots, &mut Always),
                Some(Ok(Request::GetVersion)) => protocol::version_response(eth_burner::VERSION),
                Some(Err(e)) => protocol::error_response(e, "bad request"),
                _ => protocol::error_response(ErrorCode::Unsupported, "a software party only answers mpc requests"),
            };
            let hex: String = reply.iter().map(|b| format!("{b:02x}")).collect();
            let mut out = out.lock();
            if writeln!(out, "{hex}").and_then(|_| out.flush()).is_err() {
                break;
            }
        }
    }
}

#[cfg(not(target_os = "xous"))]
fn main() { host::main() }

// Nothing to run on a board: the board is a party by itself.
#[cfg(target_os = "xous")]
fn main() {}
