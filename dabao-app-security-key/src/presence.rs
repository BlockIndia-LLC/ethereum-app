//! The person's "yes": a fresh touch on a bare pad.
//!
//! * device: a capacitive touch on pad PB1, sensed by a BIO core (`bio-lib`
//!   captouch). A thread reads the pad all the time and notes when a touch
//!   begins. No extra parts: a fingertip on the pad is enough.
//! * emulator: a file created by the tester.
//!
//! A host asks for the same request again and again while it waits. The first
//! ask "arms" the request; only a touch that begins after that counts, and it
//! is used up by the one request it approves. A finger already resting on the
//! pad approves nothing: it has to leave and come back.
use std::time::{Duration, Instant};

use crate::u2f::Presence;

/// A request the host stops asking about is forgotten after this long.
const ARMED_FOR: Duration = Duration::from_secs(30);

struct Armed {
    request: [u8; 32],
    since: Instant,
    last_ask: Instant,
}

/// Which request is waiting for its touch.
#[derive(Default)]
struct Arming(Option<Armed>);

impl Arming {
    /// When this request was first asked, if it is the one waiting; otherwise
    /// it becomes the one waiting, from now.
    fn since(&mut self, request: &[u8; 32]) -> Option<Instant> {
        let now = Instant::now();
        match &mut self.0 {
            Some(a) if a.request == *request && a.last_ask.elapsed() < ARMED_FOR => {
                a.last_ask = now;
                Some(a.since)
            }
            _ => {
                self.0 = Some(Armed { request: *request, since: now, last_ask: now });
                None
            }
        }
    }

    fn clear(&mut self) {
        self.0 = None;
    }
}

#[cfg(target_os = "xous")]
pub use device::Touch;

#[cfg(target_os = "xous")]
mod device {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// What the pad-reading thread has seen.
    #[derive(Default)]
    struct Seen {
        /// When the last touch began.
        touch_began: Option<Instant>,
        /// The untouched level and the latest reading, for `probe`.
        idle: u32,
        last: u32,
        /// Lowest and highest reading since `probe` last asked.
        low: u32,
        high: u32,
        /// Why the sensor can't be used, if it can't.
        broken: Option<String>,
    }

    /// Capacitive touch on BIO pin 1, which is pad PB1 on the dabao.
    pub struct Touch {
        seen: Arc<Mutex<Seen>>,
        arming: Arming,
    }

    const BIO_PIN: u8 = 1;
    const POLL: Duration = Duration::from_millis(20);
    /// Readings taken at start to learn the untouched level.
    const IDLE_SAMPLES: u32 = 25;
    /// Consecutive readings that make "untouched" or "touched".
    const RUN: u32 = 3;

    /// On a dabao the bare pad idles at a steady 49 (51 at most) and a
    /// fingertip reads 55 to 200, rising while it stays. The reading is the
    /// time the pad takes to charge, which a finger makes longer.
    fn idle_at_most(idle: u32) -> u32 {
        idle + (idle / 20).max(2)
    }

    fn touch_above(idle: u32) -> u32 {
        idle + (idle / 10).max(5)
    }

    fn watch(seen: Arc<Mutex<Seen>>) {
        let pad = match bio_lib::captouch::Captouch::new(arbitrary_int::u5::new(BIO_PIN), None) {
            Ok(pad) => pad,
            Err(e) => {
                log::error!("no touch sensor, the key can't approve anything: {e:?}");
                seen.lock().unwrap().broken = Some(format!("{e:?}"));
                return;
            }
        };
        // the first readings after the core starts are not settled
        std::thread::sleep(Duration::from_millis(60));
        let _ = pad.raw_status();
        let mut idle = u32::MAX;
        for _ in 0..IDLE_SAMPLES {
            std::thread::sleep(POLL);
            idle = idle.min(pad.raw_status());
        }
        if idle == 0 {
            seen.lock().unwrap().broken = Some("touch sensor reads 0".into());
            return;
        }
        log::info!("touch pad PB1 (BIO pin {BIO_PIN}): untouched level {idle}");
        {
            let mut s = seen.lock().unwrap();
            (s.idle, s.last, s.low, s.high) = (idle, idle, idle, idle);
        }
        // A touch begins when the pad was untouched for a few readings and is
        // then above the touch level for a few.
        let (mut untouched, mut quiet, mut hits) = (false, 0u32, 0u32);
        // readings in a row below the untouched level, and the highest of them
        let (mut lower, mut lower_max) = (0u32, 0u32);
        loop {
            std::thread::sleep(POLL);
            let r = pad.raw_status();
            // The untouched level only ever moves down, so a finger can't raise
            // it; and only on a few readings in a row, so one stray low reading
            // doesn't make the normal level look like a touch for ever.
            if r > 0 && r < idle {
                lower += 1;
                lower_max = lower_max.max(r);
                if lower >= RUN {
                    idle = lower_max;
                    (lower, lower_max) = (0, 0);
                }
            } else {
                (lower, lower_max) = (0, 0);
            }
            if r <= idle_at_most(idle) {
                quiet += 1;
                hits = 0;
                untouched |= quiet >= RUN;
            } else if r > touch_above(idle) {
                hits += 1;
                quiet = 0;
            } else {
                (quiet, hits) = (0, 0);
            }
            let began = untouched && hits >= RUN;
            if began {
                untouched = false;
            }
            let mut s = seen.lock().unwrap();
            (s.idle, s.last) = (idle, r);
            s.low = s.low.min(r);
            s.high = s.high.max(r);
            if began {
                s.touch_began = Some(Instant::now());
            }
        }
    }

    impl Touch {
        pub fn new() -> Self {
            let seen = Arc::new(Mutex::new(Seen::default()));
            std::thread::spawn({
                let seen = seen.clone();
                move || watch(seen)
            });
            Touch { seen, arming: Arming::default() }
        }

    }

    impl Presence for Touch {
        /// The untouched level, then the lowest and highest reading since this
        /// was last asked.
        fn probe(&mut self) -> String {
            let mut s = self.seen.lock().unwrap();
            if let Some(why) = &s.broken {
                return format!("no sensor: {why}");
            }
            let text = format!(
                "idle {} now {} low {} high {} (a touch is above {})",
                s.idle,
                s.last,
                s.low,
                s.high,
                touch_above(s.idle)
            );
            (s.low, s.high) = (s.last, s.last);
            text
        }

        fn approved(&mut self, request: &[u8; 32]) -> Result<bool, String> {
            let mut s = self.seen.lock().unwrap();
            if let Some(why) = &s.broken {
                return Err(why.clone());
            }
            let Some(since) = self.arming.since(request) else { return Ok(false) };
            match s.touch_began {
                Some(t) if t > since => {
                    // used up: one touch approves one request
                    s.touch_began = None;
                    self.arming.clear();
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
    }
}

/// Emulator: the tester creates `$U2F_KEY_APPROVE` (default
/// `target/u2f-key-approve` in this crate) after the request was first asked;
/// the file is removed when used.
#[cfg(not(target_os = "xous"))]
pub struct HostFile {
    path: std::path::PathBuf,
    arming: Arming,
}

#[cfg(not(target_os = "xous"))]
impl HostFile {
    pub fn new() -> Self {
        let path = std::env::var_os("U2F_KEY_APPROVE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/u2f-key-approve"));
        log::info!("emulated touch: create {path:?} to approve a request");
        HostFile { path, arming: Arming::default() }
    }

}

#[cfg(not(target_os = "xous"))]
impl Presence for HostFile {
    fn probe(&mut self) -> String {
        format!("emulator: approval file {:?}", self.path)
    }

    fn approved(&mut self, request: &[u8; 32]) -> Result<bool, String> {
        if self.arming.since(request).is_none() {
            // an approval left over from before this request doesn't count
            std::fs::remove_file(&self.path).ok();
            return Ok(false);
        }
        if self.path.exists() {
            std::fs::remove_file(&self.path).ok();
            self.arming.clear();
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_request_that_is_waiting_has_a_start_time() {
        let mut a = Arming::default();
        assert!(a.since(&[1; 32]).is_none(), "first ask arms");
        let t = a.since(&[1; 32]).expect("armed");
        assert_eq!(a.since(&[1; 32]), Some(t), "the start doesn't move");
        assert!(a.since(&[2; 32]).is_none(), "another request starts over");
        assert!(a.since(&[1; 32]).is_none(), "and the first one with it");
        a.clear();
        assert!(a.since(&[1; 32]).is_none());
    }
}
