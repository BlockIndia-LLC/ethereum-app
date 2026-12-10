//! Approval of a signing request by the person holding the device.
//!
//! * device: a capacitive touch on one bare pad, sensed by a BIO core
//!   (`bio-lib` captouch). No extra parts: a fingertip on the pad is enough.
//! * emulator: a file created by the tester.
//!
//! Both only accept an approval given after the request arrived: a finger
//! resting on the pad (or a stale file) approves nothing. Anything that keeps
//! the sensor from working refuses the request.
use std::time::{Duration, Instant};

/// How long a request waits for its approval.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

pub enum Decision {
    Approved,
    /// The person said no, with the device's refuse button.
    #[cfg_attr(not(all(target_os = "xous", feature = "buttons")), allow(dead_code))]
    Refused,
    /// Nobody approved in time; the text says what the sensor saw.
    TimedOut(String),
    /// The sensor can't be used: the request is refused.
    #[cfg_attr(not(target_os = "xous"), allow(dead_code))] // the emulator's file always works
    Unavailable(String),
}

pub trait Confirm {
    /// Human-readable name of what to do, for the log and error messages.
    fn how(&self) -> &'static str;
    /// The same, as the last line of the screen (at most 20 characters).
    fn prompt(&self) -> &'static str { "Approve" }
    /// Put what is being asked on the device's own screen, as lines of a colour
    /// (RGB565) and text. An error means it is not there, and nothing must be
    /// approved. Without a screen this does nothing.
    fn show(&mut self, _lines: &[(u16, String)]) -> Result<(), String> { Ok(()) }
    /// How many lines a request may have. More than the screen's ten only if the device can scroll.
    fn rows(&self) -> usize { 10 }
    /// Set the device's status light, if it has one, to this red, green and blue.
    fn light(&mut self, _rgb: (u8, u8, u8)) {}
    /// What the device shows and the colour of its light when nothing is asked of it.
    fn rest_is(&mut self, _lines: &[(u16, String)], _rgb: (u8, u8, u8)) {}
    /// Once `after` has passed, unless something else is shown or the light set first, go back to
    /// what `rest_is` gave: how a request ended is news for a few seconds, not a state.
    fn rest_after(&mut self, _after: Duration) {}
    fn timeout(&self) -> Duration;
    fn confirm(&mut self) -> Decision;
    /// Development aid: what the sensor reads over the next half second, as
    /// text. Approves nothing.
    fn probe(&mut self) -> String;
}

/// Capacitive touch on BIO pin 1, which is pad PB1 on the dabao.
#[cfg(target_os = "xous")]
pub struct Touch {
    pad: Option<bio_lib::captouch::Captouch>,
    why_not: String,
    /// After the pad: the screen adds its pins to the BIO mapping without
    /// disturbing the pad's.
    screen: std::sync::Arc<std::sync::Mutex<SendScreen>>,
    /// Counts the times something was shown or the light set: going back to rest gives way to
    /// anything newer.
    changes: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// What to go back to: see `rest_is`.
    rest: Vec<(u16, String)>,
    rest_rgb: (u8, u8, u8),
    /// A status light on pad PB5, if this build has one and it started.
    #[cfg(feature = "light")]
    light: Option<std::sync::Arc<std::sync::Mutex<SendLight>>>,
    #[cfg(feature = "buttons")]
    buttons: crate::buttons::Buttons,
    /// What was last shown, in full, and the first body line on the screen now.
    #[cfg(feature = "buttons")]
    shown: Vec<(u16, String)>,
    #[cfg(feature = "buttons")]
    top: usize,
}

/// The screen, for the thread that puts it back to rest.
#[cfg(target_os = "xous")]
struct SendScreen(crate::screen::Screen);
// Safety: the screen's registers are its own FIFOs', and every use of them is behind the mutex.
#[cfg(target_os = "xous")]
unsafe impl Send for SendScreen {}

/// The light, for the thread that sets it back to its resting colour.
#[cfg(all(target_os = "xous", feature = "light"))]
struct SendLight(crate::light::Light);
// Safety: the light's registers are its own FIFO's, and every use of them is behind the mutex.
#[cfg(all(target_os = "xous", feature = "light"))]
unsafe impl Send for SendLight {}

/// The status light, if it starts. A board without one works as before.
#[cfg(all(target_os = "xous", feature = "light"))]
fn start_light() -> Option<std::sync::Arc<std::sync::Mutex<SendLight>>> {
    match crate::light::Light::new() {
        Ok(light) => {
            log::info!("status light on pad PB5 (BIO pin 5)");
            Some(std::sync::Arc::new(std::sync::Mutex::new(SendLight(light))))
        }
        Err(e) => {
            log::error!("no status light: {e}");
            None
        }
    }
}

#[cfg(target_os = "xous")]
impl Touch {
    const BIO_PIN: u8 = 1;
    const POLL: Duration = Duration::from_millis(20);
    /// Readings taken at the start of a request to learn the untouched level.
    const IDLE_SAMPLES: u32 = 15;
    /// Consecutive readings above the touch level that make a touch.
    const HITS: u32 = 3;

    pub fn new() -> Self {
        // The touch pad is started last. Its BIO core takes its clock from the pad's pin, and
        // xous-core's HAL (bio_hw.rs, apply_config) switches that off for cores 1 to 3 whenever a
        // core with an ordinary clock is set up on core 3: it masks with 0xb0111 where 0b0111 is
        // meant. Then the pad reads one constant number, touched or not. Nothing is set up after
        // the pad here, so nothing can switch its clock off.
        #[cfg(feature = "light")]
        let light = start_light();
        let mut screen = crate::screen::Screen::new();
        screen.start();
        // `SetOnly`: the light's and the screen's pins stay mapped
        let pad = bio_lib::captouch::Captouch::new(
            arbitrary_int::u5::new(Self::BIO_PIN),
            Some(bao1x_api::bio::IoConfigMode::SetOnly),
        );
        let (pad, why_not) = match pad {
            Ok(pad) => {
                log::info!("touch-to-confirm on pad PB1 (BIO pin {})", Self::BIO_PIN);
                (Some(pad), String::new())
            }
            Err(e) => {
                log::error!("no touch sensor, signing is disabled: {e:?}");
                (None, format!("{e:?}"))
            }
        };
        Touch {
            pad,
            why_not,
            screen: std::sync::Arc::new(std::sync::Mutex::new(SendScreen(screen))),
            changes: Default::default(),
            rest: Vec::new(),
            rest_rgb: (0, 0, 0),
            #[cfg(feature = "light")]
            light,
            #[cfg(feature = "buttons")]
            buttons: crate::buttons::Buttons::new(),
            #[cfg(feature = "buttons")]
            shown: Vec::new(),
            #[cfg(feature = "buttons")]
            top: 0,
        }
    }

    /// The screen's ten lines.
    #[cfg(feature = "buttons")]
    const SCREEN_ROWS: usize = 10;
    /// A request may be this long: it is scrolled.
    #[cfg(feature = "buttons")]
    const MOST_ROWS: usize = 40;

    /// Whether the end of what is shown is on the screen.
    #[cfg(feature = "buttons")]
    fn at_end(&self) -> bool {
        self.shown.len() <= Self::SCREEN_ROWS || self.top + Self::SCREEN_ROWS - 1 >= self.shown.len() - 1
    }

    /// Draws the part of `shown` that starts at `top`. A request that fits is drawn whole. A longer
    /// one keeps its last line, the prompt, for the end: until then the bottom line says there is more.
    #[cfg(feature = "buttons")]
    fn draw(&mut self) -> Result<(), String> {
        use crate::screen::Line;
        let line = |(colour, text): &(u16, String)| Line { colour: *colour, text: text.clone() };
        let lines: Vec<Line> = if self.shown.len() <= Self::SCREEN_ROWS {
            self.shown.iter().map(line).collect()
        } else {
            let body = &self.shown[..self.shown.len() - 1];
            let mut lines: Vec<Line> = body.iter().skip(self.top).take(Self::SCREEN_ROWS - 1).map(line).collect();
            if self.at_end() {
                lines.push(line(&self.shown[self.shown.len() - 1]));
            } else {
                // orange
                lines.push(Line { colour: 0xfd20, text: "Joystick down: more".into() });
            }
            lines
        };
        self.screen.lock().unwrap().0.show(&lines)
    }
}

#[cfg(target_os = "xous")]
impl Confirm for Touch {
    #[cfg(not(feature = "buttons"))]
    fn how(&self) -> &'static str { "touch pad PB1" }

    #[cfg(not(feature = "buttons"))]
    fn prompt(&self) -> &'static str { "Touch pad to approve" }

    #[cfg(not(feature = "buttons"))]
    fn show(&mut self, lines: &[(u16, String)]) -> Result<(), String> {
        let lines: Vec<crate::screen::Line> =
            lines.iter().map(|(colour, text)| crate::screen::Line { colour: *colour, text: text.clone() }).collect();
        self.changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.screen.lock().unwrap().0.show(&lines)
    }

    #[cfg(feature = "buttons")]
    fn how(&self) -> &'static str { "press the green button or touch pad PB1" }

    #[cfg(feature = "buttons")]
    fn prompt(&self) -> &'static str { "Green: yes   Red: no" }

    #[cfg(feature = "buttons")]
    fn rows(&self) -> usize { Self::MOST_ROWS }

    #[cfg(feature = "buttons")]
    fn show(&mut self, lines: &[(u16, String)]) -> Result<(), String> {
        self.changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.shown = lines.to_vec();
        self.top = 0;
        self.draw()
    }

    #[cfg(feature = "light")]
    fn light(&mut self, rgb: (u8, u8, u8)) {
        use std::sync::atomic::Ordering;
        self.changes.fetch_add(1, Ordering::SeqCst);
        if let Some(light) = &self.light {
            if let Err(e) = light.lock().unwrap().0.set(rgb) {
                log::error!("status light: {e}");
            }
        }
    }

    fn rest_is(&mut self, lines: &[(u16, String)], rgb: (u8, u8, u8)) {
        self.rest = lines.to_vec();
        self.rest_rgb = rgb;
    }

    fn rest_after(&mut self, after: Duration) {
        use std::sync::atomic::Ordering;
        if self.rest.is_empty() {
            return;
        }
        let lines: Vec<crate::screen::Line> =
            self.rest.iter().map(|(colour, text)| crate::screen::Line { colour: *colour, text: text.clone() }).collect();
        let screen = self.screen.clone();
        let (changes, mine) = (self.changes.clone(), self.changes.load(Ordering::SeqCst));
        #[cfg(feature = "light")]
        let (light, rgb) = (self.light.clone(), self.rest_rgb);
        std::thread::spawn(move || {
            std::thread::sleep(after);
            {
                // the lock first: anything newer is either counted by now, or is drawn after this
                let mut screen = screen.lock().unwrap();
                if changes.load(Ordering::SeqCst) != mine {
                    return;
                }
                screen.0.show(&lines).ok();
            }
            #[cfg(feature = "light")]
            if let Some(light) = light {
                let mut light = light.lock().unwrap();
                if changes.load(Ordering::SeqCst) == mine {
                    light.0.set(rgb).ok();
                }
            }
        });
    }

    fn timeout(&self) -> Duration { DEFAULT_TIMEOUT }

    fn confirm(&mut self) -> Decision {
        let Some(pad) = self.pad.as_ref() else {
            return Decision::Unavailable(format!("touch sensor: {}", self.why_not));
        };
        // The untouched level, measured now: the reading is the time the pad
        // takes to charge, which a finger makes longer. A finger already on
        // the pad raises this level, so it has to leave and come back.
        let (mut lo, mut hi) = (u32::MAX, 0u32);
        for _ in 0..Self::IDLE_SAMPLES {
            let r = pad.raw_status();
            lo = lo.min(r);
            hi = hi.max(r);
            std::thread::sleep(Self::POLL);
        }
        if hi == 0 {
            return Decision::Unavailable("touch sensor reads 0".into());
        }
        // On a dabao the bare pad idles at a steady 49 (51 at most) and a
        // fingertip reads 55 to 200, rising while it stays.
        let level = hi.saturating_add((hi / 10).max(5));
        #[cfg_attr(feature = "buttons", allow(unused_mut))]
        let mut start = Instant::now();
        let (mut hits, mut peak) = (0, 0u32);
        // A button counts once it has been seen up: one held down, or shorted, does nothing.
        #[cfg(feature = "buttons")]
        let (mut green_up, mut red_up, mut was) = (false, false, crate::buttons::Pressed::default());
        while start.elapsed() < self.timeout() {
            #[cfg(feature = "buttons")]
            {
                let now = self.buttons.read();
                green_up |= !now.green;
                red_up |= !now.red;
                if now.red && was.red && red_up {
                    return Decision::Refused;
                }
                // one line per push of the joystick, and the wait starts again: reading takes time
                let most = self.shown.len().saturating_sub(Self::SCREEN_ROWS);
                let top = if now.down && !was.down {
                    (self.top + 1).min(most)
                } else if now.up && !was.up {
                    self.top.saturating_sub(1)
                } else {
                    self.top
                };
                if top != self.top {
                    self.top = top;
                    if let Err(e) = self.draw() {
                        return Decision::Unavailable(format!("screen: {e}"));
                    }
                    start = Instant::now();
                }
                // green, held for two readings, and only with the end of the request on the screen
                if now.green && was.green && green_up && self.at_end() {
                    return Decision::Approved;
                }
                was = now;
            }
            let r = self.pad.as_ref().map_or(0, |pad| pad.raw_status());
            peak = peak.max(r);
            #[cfg(feature = "buttons")]
            let may = self.at_end();
            #[cfg(not(feature = "buttons"))]
            let may = true;
            if r > level && may {
                hits += 1;
                if hits >= Self::HITS {
                    return Decision::Approved;
                }
            } else {
                hits = 0;
            }
            std::thread::sleep(Self::POLL);
        }
        Decision::TimedOut(format!("idle {lo}..{hi}, peak {peak}, a touch is above {level}"))
    }

    fn probe(&mut self) -> String {
        let Some(pad) = self.pad.as_ref() else {
            return format!("no sensor: {}", self.why_not);
        };
        let (mut lo, mut hi) = (u32::MAX, 0u32);
        for _ in 0..25 {
            let r = pad.raw_status();
            lo = lo.min(r);
            hi = hi.max(r);
            std::thread::sleep(Self::POLL);
        }
        format!("{lo} {hi}")
    }
}

/// Emulator: the tester creates `$ETH_BURNER_APPROVE` (default
/// `target/eth-burner-approve` in this crate) to approve one request; the file
/// is removed when used. `ETH_BURNER_CONFIRM_MS` changes the timeout.
#[cfg(not(target_os = "xous"))]
pub struct HostFile {
    path: std::path::PathBuf,
    timeout: Duration,
}

#[cfg(not(target_os = "xous"))]
impl HostFile {
    pub fn new() -> Self {
        let path = std::env::var_os("ETH_BURNER_APPROVE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/eth-burner-approve"));
        let timeout = std::env::var("ETH_BURNER_CONFIRM_MS")
            .ok()
            .and_then(|ms| ms.parse().ok())
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_TIMEOUT);
        log::info!("emulated approval: create {path:?} within {timeout:?} of a request");
        HostFile { path, timeout }
    }
}

#[cfg(not(target_os = "xous"))]
impl Confirm for HostFile {
    fn how(&self) -> &'static str { "create the approval file" }

    fn prompt(&self) -> &'static str { "Approve with file" }

    fn timeout(&self) -> Duration { self.timeout }

    fn confirm(&mut self) -> Decision {
        // an approval left over from before this request doesn't count
        std::fs::remove_file(&self.path).ok();
        let start = Instant::now();
        while start.elapsed() < self.timeout {
            if self.path.exists() {
                std::fs::remove_file(&self.path).ok();
                return Decision::Approved;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Decision::TimedOut("no approval file".into())
    }

    fn probe(&mut self) -> String {
        format!("approval file present: {}", self.path.exists())
    }
}
