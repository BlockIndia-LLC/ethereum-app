//! What the person holding the device is shown before they approve.
//!
//! With the `screen` feature the approver drives a Waveshare Pico-LCD-1.3
//! (ST7789VW, 240x240) through one BIO core, and a signing request is only put
//! to the touch pad once it is on that screen in full. Wiring (display pin ->
//! dabao pin):
//!
//!   DIN -> PB14   CLK -> PC0   CS -> PC1   DC -> PC2   RST -> PB13
//!   BL  -> 3V3    VCC -> VSYS  GND -> GND
//!
//! The display can't answer, so a missing or miswired display is not noticed:
//! the screen is something to read before touching, not a lock.
//!
//! Without the feature (and in the emulator) the same lines only go to the log.
use signer_core::alloy_primitives::U256;
use signer_core::{DecodedTx, MessageKind, SignRequest};

pub const COLS: usize = 20;
pub const ROWS: usize = 10;

pub const WHITE: u16 = 0xffff;
pub const YELLOW: u16 = 0xffe0;
pub const CYAN: u16 = 0x07ff;
pub const GREEN: u16 = 0x07e0;
pub const ORANGE: u16 = 0xfd20;
pub const RED: u16 = 0xf800;
pub const GREY: u16 = 0xc618; // light: the darker 0x8410 was hard to read on the panel

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub colour: u16,
    pub text: String,
}

/// `text` as lines of at most `width` characters. Anything that isn't
/// printable ASCII becomes `?`, so what is drawn is what was measured.
fn wrap(colour: u16, text: &str, width: usize) -> Vec<Line> {
    let clean: Vec<char> = text.chars().map(|c| if (' '..='~').contains(&c) { c } else { '?' }).collect();
    clean.chunks(width.max(1)).map(|c| Line { colour, text: c.iter().collect() }).collect()
}

/// Wei as ether, exactly: 18 decimals with the trailing zeros removed.
fn ether(wei: U256) -> String {
    let digits = format!("{:0>19}", wei.to_string());
    let (whole, frac) = digits.split_at(digits.len() - 18);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { whole.to_string() } else { format!("{whole}.{frac}") }
}

fn chain_name(id: Option<u64>) -> String {
    match id {
        None => "ALL CHAINS (replay)".into(),
        Some(1) => "Ethereum mainnet".into(),
        Some(11155111) => "Sepolia testnet".into(),
        Some(17000) => "Holesky testnet".into(),
        Some(10) => "Optimism".into(),
        Some(137) => "Polygon".into(),
        Some(8453) => "Base".into(),
        Some(42161) => "Arbitrum One".into(),
        Some(n) => format!("Chain {n}"),
    }
}

/// The screen for one signing request, or why it can't be shown in full. A
/// transaction that doesn't fit is refused rather than shown in part.
pub fn request_lines(req: &SignRequest, how: &str) -> Result<Vec<Line>, String> {
    let mut lines = Vec::new();
    match &req.message {
        MessageKind::Transaction(tx) => {
            let kind = match tx {
                DecodedTx::Legacy(_) | DecodedTx::Eip1559(_) => "SIGN TRANSACTION",
                DecodedTx::Eip7702(_) => "SIGN 7702 DELEGATION",
            };
            let d = tx.display();
            lines.extend(wrap(YELLOW, kind, COLS));
            lines.extend(wrap(WHITE, &format!("Send {} ETH", ether(d.value)), COLS));
            match d.to {
                // 42 characters as three lines of 14: easier to compare than 20 + 20 + 2
                Some(to) => lines.extend(wrap(CYAN, &to.to_checksum(None), 14)),
                None => lines.extend(wrap(ORANGE, "To: NEW CONTRACT", COLS)),
            }
            lines.extend(wrap(WHITE, &chain_name(d.chain_id), COLS));
            // rounded up to a millionth of an ether, so the fee is never understated
            let unit = U256::from(1_000_000_000_000u64);
            let fee = d.max_fee.saturating_add(unit - U256::from(1u8)) / unit * unit;
            lines.extend(wrap(GREY, &format!("Max fee {} ETH", ether(fee)), COLS));
            if !d.calldata.is_empty() {
                let selector: String = d.calldata.iter().take(4).map(|b| format!("{b:02x}")).collect();
                lines.extend(wrap(ORANGE, &format!("Data {} B {selector}", d.calldata.len()), COLS));
            }
        }
        MessageKind::Eip191(m) => {
            lines.extend(wrap(YELLOW, "SIGN MESSAGE", COLS));
            let text = match &m.as_utf8 {
                Some(t) => t.clone(),
                None => m.raw.iter().map(|b| format!("{b:02x}")).collect(),
            };
            let mut body = wrap(WHITE, &text, COLS);
            // a message is for reading, not for paying: a long one is cut, and says so
            let room = ROWS - 3;
            if body.len() > room {
                body.truncate(room);
                lines.extend(body);
                lines.extend(wrap(ORANGE, &format!("...of {} bytes", m.raw.len()), COLS));
            } else {
                lines.extend(body);
            }
        }
        MessageKind::Eip712(t) => {
            lines.extend(wrap(YELLOW, "SIGN TYPED DATA", COLS));
            lines.extend(wrap(WHITE, "EIP-712 digest:", COLS));
            lines.extend(wrap(CYAN, &t.eip712_digest.to_string(), COLS));
        }
    }
    lines.extend(wrap(GREEN, how, COLS));
    if lines.len() > ROWS {
        return Err(format!("the request needs {} lines and the screen has {ROWS}", lines.len()));
    }
    Ok(lines)
}

/// The screen between requests: what just happened, and this device's address.
pub fn status_lines(head: &str, colour: u16, address: &str) -> Vec<Line> {
    let mut lines = wrap(colour, head, COLS);
    lines.push(Line { colour: WHITE, text: String::new() });
    lines.extend(wrap(WHITE, &format!("Dabao signer {}", crate::VERSION), COLS));
    lines.push(Line { colour: WHITE, text: String::new() });
    lines.extend(wrap(GREY, "This device:", COLS));
    lines.extend(wrap(CYAN, address, 14));
    lines.truncate(ROWS);
    lines
}

pub struct Screen {
    #[cfg(all(target_os = "xous", feature = "screen"))]
    lcd: Option<Result<lcd::Lcd, String>>,
}

impl Screen {
    pub fn new() -> Self {
        #[cfg(all(target_os = "xous", feature = "screen"))]
        return Screen { lcd: None };
        #[cfg(not(all(target_os = "xous", feature = "screen")))]
        Screen {}
    }

    /// Starts the screen's BIO core, if this build has a screen and it is not started yet.
    pub fn start(&mut self) {
        #[cfg(all(target_os = "xous", feature = "screen"))]
        self.lcd.get_or_insert_with(|| {
            let lcd = lcd::Lcd::new();
            match &lcd {
                Ok(_) => log::info!("screen: ST7789 on a BIO core"),
                Err(e) => log::error!("no screen, signing is disabled: {e}"),
            }
            lcd
        });
    }

    /// For `status`: whether there is a screen, and if it started.
    pub fn state(&self) -> String {
        #[cfg(all(target_os = "xous", feature = "screen"))]
        return match &self.lcd {
            None => "screen: not started yet".into(),
            Some(Ok(_)) => "screen: running".into(),
            Some(Err(e)) => format!("screen: failed ({e})"),
        };
        #[cfg(not(all(target_os = "xous", feature = "screen")))]
        "screen: none in this build".into()
    }

    /// Puts the lines on the screen. An error means they are not there.
    pub fn show(&mut self, lines: &[Line]) -> Result<(), String> {
        for l in lines {
            log::info!("screen| {}", l.text);
        }
        #[cfg(all(target_os = "xous", feature = "screen"))]
        {
            self.start();
            match self.lcd.as_mut().expect("just started") {
                Ok(lcd) => lcd.lines(lines),
                Err(e) => Err(e.clone()),
            }
        }
        #[cfg(not(all(target_os = "xous", feature = "screen")))]
        Ok(())
    }
}

#[cfg(all(target_os = "xous", feature = "screen"))]
mod lcd {
    use std::time::{Duration, Instant};

    use bao1x_api::bio::*;
    use bao1x_api::bio_code;
    use bao1x_api::bio_resources::*;
    use bao1x_hal::bio::{Bio, CoreCsr};
    use utralib::utra::bio_bdma;

    use super::{Line, COLS, ROWS};

    // BIO pin numbers: BIO n is PB n for 0..15, and PC (n - 16) for 16..31.
    const PIN_RST: u8 = 13; // PB13
    const PIN_DIN: u8 = 14; // PB14
    const PIN_CLK: u8 = 16; // PC0
    const PIN_CS: u8 = 17; // PC1
    const PIN_DC: u8 = 18; // PC2

    /// The BIO core waits for this clock twice per bit, so SPI runs at half of it.
    const QUANTUM_HZ: u32 = 8_000_000;

    const W: u32 = 240;
    const H: u32 = 240;

    // Words understood by the BIO program.
    const WORD_FILL: u32 = 1 << 31; // bits 30:16 pixel count, bits 15:0 pixel
    const WORD_CTRL: u32 = 1 << 30; // bit 0 is the RST level; answers with a token
    const BYTE_IS_DATA: u32 = 1 << 8; // on a plain byte word: DC high

    const FONT: &[u8] = include_bytes!("font6x12_1bpp.raw");
    const FONT_W: u32 = 6;
    const FONT_H: u32 = 12;
    const SCALE: u32 = 2;
    const BLACK: u16 = 0;

    pub struct Lcd {
        // the handles keep the FIFO mappings alive
        _bio: Bio,
        _tx_handle: CoreHandle,
        _rx_handle: CoreHandle,
        _grant: ResourceGrant,
        tx: CoreCsr,
        rx: CoreCsr,
    }

    impl Lcd {
        pub fn new() -> Result<Self, String> {
            let mut bio = Bio::new();
            let spec = ResourceSpec {
                claimer: "Lcd".to_string(),
                cores: vec![CoreRequirement::Any],
                fifos: vec![Fifo::Fifo1, Fifo::Fifo2],
                static_pins: vec![PIN_RST, PIN_DIN, PIN_CLK, PIN_CS, PIN_DC],
                dynamic_pin_count: 0,
            };
            let grant = bio.claim_resources(&spec).map_err(|e| format!("claiming BIO resources: {e:?}"))?;
            let config = CoreConfig { clock_mode: ClockMode::TargetFreqInt(QUANTUM_HZ) };
            bio.init_core(grant.cores[0], lcd_kernel(), config).map_err(|e| format!("loading BIO core: {e:?}"))?;
            bio.set_core_run_state(&grant, true);

            let mut io = IoConfig::default();
            io.mapped = spec.static_pins.iter().fold(0u32, |m, &p| m | (1 << p));
            // only add our pins: the touch pad's pin is mapped to another core
            io.mode = IoConfigMode::SetOnly;
            bio.setup_io_config(io).map_err(|e| format!("mapping pins: {e:?}"))?;

            let tx_handle = unsafe { bio.get_core_handle(Fifo::Fifo1) }
                .map_err(|e| format!("FIFO1: {e:?}"))?
                .ok_or("no FIFO1 handle")?;
            let rx_handle = unsafe { bio.get_core_handle(Fifo::Fifo2) }
                .map_err(|e| format!("FIFO2: {e:?}"))?
                .ok_or("no FIFO2 handle")?;
            let mut lcd = Lcd {
                tx: CoreCsr::from_handle(&tx_handle),
                rx: CoreCsr::from_handle(&rx_handle),
                _bio: bio,
                _tx_handle: tx_handle,
                _rx_handle: rx_handle,
                _grant: grant,
            };
            // the program's first five words are its pin masks, in this order
            for pin in [PIN_DIN, PIN_CLK, PIN_CS, PIN_DC, PIN_RST] {
                lcd.push(1 << pin)?;
            }
            lcd.start()?;
            Ok(lcd)
        }

        /// Queues one word for the BIO core, waiting for room in its 8-deep FIFO.
        fn push(&mut self, word: u32) -> Result<(), String> {
            let mut waited: Option<Instant> = None;
            while self.tx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) >= 8 {
                let since = *waited.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(3) {
                    return Err("the BIO core stopped taking data".to_string());
                }
                xous::yield_slice();
            }
            self.tx.csr.wo(bio_bdma::SFR_TXF1, word);
            Ok(())
        }

        /// Sets RST and waits until the BIO core has sent everything queued before it.
        fn sync(&mut self, rst_high: bool) -> Result<(), String> {
            self.push(WORD_CTRL | rst_high as u32)?;
            let start = Instant::now();
            while self.rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL2) == 0 {
                if start.elapsed() > Duration::from_secs(5) {
                    return Err("the BIO core did not finish".to_string());
                }
                xous::yield_slice();
            }
            let _ = self.rx.csr.r(bio_bdma::SFR_RXF2);
            Ok(())
        }

        fn cmd(&mut self, cmd: u8, data: &[u8]) -> Result<(), String> {
            self.push(cmd as u32)?;
            for &d in data {
                self.push(BYTE_IS_DATA | d as u32)?;
            }
            Ok(())
        }

        /// Hardware reset, then the settings Waveshare uses for this module.
        fn start(&mut self) -> Result<(), String> {
            let ms = |n| std::thread::sleep(Duration::from_millis(n));
            self.sync(true)?;
            ms(20);
            self.sync(false)?;
            ms(20);
            self.sync(true)?;
            ms(150);
            self.cmd(0x11, &[])?; // sleep out
            self.sync(true)?;
            ms(150);
            self.cmd(0x36, &[0x70])?; // orientation as on Waveshare's board; RGB order
            self.cmd(0x3a, &[0x55])?; // 16 bits per pixel
            self.cmd(0xb2, &[0x0c, 0x0c, 0x00, 0x33, 0x33])?; // porch
            self.cmd(0xb7, &[0x35])?; // gate voltages
            self.cmd(0xbb, &[0x19])?; // VCOM
            self.cmd(0xc0, &[0x2c])?;
            self.cmd(0xc2, &[0x01])?;
            self.cmd(0xc3, &[0x12])?;
            self.cmd(0xc4, &[0x20])?;
            self.cmd(0xc6, &[0x0f])?; // 60 Hz
            self.cmd(0xd0, &[0xa4, 0xa1])?;
            self.cmd(0xe0, &[0xd0, 0x04, 0x0d, 0x11, 0x13, 0x2b, 0x3f, 0x54, 0x4c, 0x18, 0x0d, 0x0b, 0x1f, 0x23])?;
            self.cmd(0xe1, &[0xd0, 0x04, 0x0c, 0x11, 0x13, 0x2c, 0x3f, 0x44, 0x51, 0x2f, 0x1f, 0x1f, 0x20, 0x23])?;
            self.cmd(0x21, &[])?; // this panel shows true colours with inversion on
            self.cmd(0x13, &[])?; // normal display mode
            self.cmd(0x29, &[])?; // display on
            self.sync(true)
        }

        fn run(&mut self, colour: u16, mut count: u32) -> Result<(), String> {
            while count > 0 {
                let n = count.min(0x7fff);
                self.push(WORD_FILL | (n << 16) | colour as u32)?;
                count -= n;
            }
            Ok(())
        }

        /// Redraws the whole screen: the lines from the top, black below them.
        pub fn lines(&mut self, lines: &[Line]) -> Result<(), String> {
            let (cw, ch) = (FONT_W * SCALE, FONT_H * SCALE);
            let rows: Vec<(u16, &[u8])> = lines.iter().take(ROWS).map(|l| (l.colour, l.text.as_bytes())).collect();
            let pixel = |x: u32, y: u32| -> u16 {
                let (col, row) = ((x / cw) as usize, (y / ch) as usize);
                match rows.get(row).and_then(|(colour, text)| text.get(col).map(|&c| (*colour, c))) {
                    Some((colour, c)) if col < COLS && glyph_bit(c, (x % cw) / SCALE, (y % ch) / SCALE) => colour,
                    _ => BLACK,
                }
            };
            let (x1, y1) = (W - 1, H - 1);
            self.cmd(0x2a, &[0, 0, (x1 >> 8) as u8, x1 as u8])?;
            self.cmd(0x2b, &[0, 0, (y1 >> 8) as u8, y1 as u8])?;
            self.cmd(0x2c, &[])?;
            // sent as runs of one colour
            for y in 0..H {
                let (mut colour, mut count) = (pixel(0, y), 0);
                for x in 0..W {
                    let c = pixel(x, y);
                    if c != colour {
                        self.run(colour, count)?;
                        colour = c;
                        count = 0;
                    }
                    count += 1;
                }
                self.run(colour, count)?;
            }
            self.sync(true)
        }
    }

    /// The font is one picture, 16 characters per row, starting at the space character.
    fn glyph_bit(ch: u8, gx: u32, gy: u32) -> bool {
        if !(b' '..=b'~').contains(&ch) {
            return false;
        }
        let index = (ch - b' ') as u32;
        let bit = (index % 16) * FONT_W + gx + ((index / 16) * FONT_H + gy) * 16 * FONT_W;
        FONT[(bit / 8) as usize] & (1 << (7 - bit % 8)) != 0
    }

    // The BIO program: a write-only SPI master (mode 0, most significant bit first).
    //
    // FIFO1 - words from the host      FIFO2 - a token after each control word
    //
    // The first five words are pin masks: DIN, CLK, CS, DC, RST. After that:
    //   bit 31 set   fill: send the pixel in bits 15:0, (bits 30:16) times, DC high
    //   bit 30 set   control: RST takes the level of bit 0, then a token goes into FIFO2
    //   bit 29 set   one 16-bit data word from bits 15:0, DC high
    //   otherwise    one byte from bits 7:0, DC takes the level of bit 8
    // CS is low for the length of each word and high between words.
    //
    // Each bit waits for the quantum twice, so the SPI clock is half the quantum rate.
    // Immediates and shift amounts here avoid the value 20 (BIO erratum "phantom rs2"),
    // and there are no lui/auipc instructions (erratum "phantom rs1").
    #[rustfmt::skip]
    bio_code!(lcd_kernel, LCD_KERNEL_START, LCD_KERNEL_END,
        "mv x1, x17",          // DIN mask
        "mv x2, x17",          // CLK mask
        "mv x3, x17",          // CS mask
        "mv x4, x17",          // DC mask
        "mv x5, x17",          // RST mask
        "or x13, x1, x2",
        "or x13, x13, x3",
        "or x13, x13, x4",
        "or x13, x13, x5",
        "mv x26, x13",         // all GPIO actions touch only our five pins
        "xori x6, x1, -1",     // inverted masks: writing one to x23 clears that pin alone
        "xori x7, x2, -1",
        "xori x8, x3, -1",
        "xori x9, x4, -1",
        "xori x10, x5, -1",
        "mv x22, x3",          // CS high
        "mv x22, x5",          // RST high
        "mv x22, x4",          // DC high
        "mv x23, x7",          // CLK low
        "mv x23, x6",          // DIN low
        "mv x24, x13",         // make the five pins outputs
    "10:",
        "mv x11, x17",         // next word from the host
        "blt x11, x0, 13f",    // bit 31: fill
        "slli x13, x11, 1",
        "blt x13, x0, 50f",    // bit 30: control
        "slli x13, x11, 2",
        "blt x13, x0, 12f",    // bit 29: 16-bit data
        // one byte, DC from bit 8
        "andi x13, x11, 0x100",
        "beq x13, x0, 11f",
        "mv x22, x4",          // DC high
        "slli x11, x11, 24",
        "li x12, 8",
        "li x14, 1",
        "j 40f",
    "11:",
        "mv x23, x9",          // DC low
        "slli x11, x11, 24",
        "li x12, 8",
        "li x14, 1",
        "j 40f",
    "12:", // one 16-bit data word
        "mv x22, x4",          // DC high
        "slli x11, x11, 16",
        "li x12, 16",
        "li x14, 1",
        "j 40f",
    "13:", // fill
        "mv x22, x4",          // DC high
        "slli x14, x11, 1",
        "srli x14, x14, 17",   // repeat count
        "slli x11, x11, 16",
        "li x12, 16",
    "40:", // send the top x12 bits of x11, x14 times over
        "mv x23, x8",          // CS low
    "41:",
        "mv x15, x11",
        "mv x13, x12",
    "42:",
        "bge x15, x0, 43f",
        "mv x22, x1",          // DIN high
        "j 44f",
    "43:",
        "mv x23, x6",          // DIN low
    "44:",
        "mv x20, x0",          // wait for the quantum
        "mv x22, x2",          // CLK high: the display reads DIN here
        "slli x15, x15, 1",
        "addi x13, x13, -1",
        "mv x20, x0",          // wait for the quantum
        "mv x23, x7",          // CLK low
        "bne x13, x0, 42b",
        "addi x14, x14, -1",
        "bne x14, x0, 41b",
        "mv x22, x3",          // CS high
        "j 10b",
    "50:", // control
        "andi x13, x11, 1",
        "beq x13, x0, 51f",
        "mv x22, x5",          // RST high
        "j 52f",
    "51:",
        "mv x23, x10",         // RST low
    "52:",
        "mv x18, x31",         // token: everything before this word has been sent
        "j 10b"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ether_is_exact() {
        assert_eq!(ether(U256::ZERO), "0");
        assert_eq!(ether(U256::from(1u8)), "0.000000000000000001");
        assert_eq!(ether(U256::from(10_000_000_000_000_000u64)), "0.01");
        assert_eq!(ether(U256::from(1_500_000_000_000_000_000u64)), "1.5");
        assert_eq!(ether(U256::from(12u8) * U256::from(1_000_000_000_000_000_000u64)), "12");
    }

    #[test]
    fn wrapping_keeps_every_character_and_hides_none() {
        let l = wrap(WHITE, "0xb684148F96CE2FC06db8674403aB65FE33452d95", 14);
        assert_eq!(l.len(), 3);
        assert_eq!(l.iter().map(|l| l.text.as_str()).collect::<String>(), "0xb684148F96CE2FC06db8674403aB65FE33452d95");
        assert_eq!(wrap(WHITE, "a\u{202e}b\n", 20)[0].text, "a?b?");
    }

    #[test]
    fn the_status_screen_fits() {
        let l = status_lines("READY", GREEN, "0xb684148F96CE2FC06db8674403aB65FE33452d95");
        assert!(l.len() <= ROWS);
        assert!(l.iter().all(|l| l.text.len() <= COLS));
    }
}
