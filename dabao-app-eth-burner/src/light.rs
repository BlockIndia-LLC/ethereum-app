//! One WS2812 status light on pad PB5, driven by a BIO core (feature `light`).
//!
//! xous-core's `bio_lib::ws2812` needs BIO FIFOs 1 and 2, which the display also needs, and the touch
//! pad has FIFO 3. This driver takes only FIFO 0, so one board can have the touch pad, the display and
//! the light together. It drives a single light and does not report when it is done: a colour is 30
//! microseconds on the wire, and the board changes colour a few times per request.

use std::time::{Duration, Instant};

use bao1x_api::bio::*;
use bao1x_api::bio_code;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::{Bio, CoreCsr};
use utralib::utra::bio_bdma;

/// BIO pin 5 is pad PB5.
const PIN: u8 = 5;
/// The bit timings below count this clock: 150 ns.
const QUANTUM_HZ: u32 = 6_666_667;

pub struct Light {
    // the handle keeps the FIFO mapping alive
    _bio: Bio,
    _handle: CoreHandle,
    _grant: ResourceGrant,
    tx: CoreCsr,
}

impl Light {
    pub fn new() -> Result<Self, String> {
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "Light".to_string(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0],
            static_pins: vec![PIN],
            dynamic_pin_count: 0,
        };
        let grant = bio.claim_resources(&spec).map_err(|e| format!("claiming BIO resources: {e:?}"))?;
        let config = CoreConfig { clock_mode: ClockMode::TargetFreqInt(QUANTUM_HZ) };
        bio.init_core(grant.cores[0], light_kernel(), config).map_err(|e| format!("loading BIO core: {e:?}"))?;
        bio.set_core_run_state(&grant, true);

        let mut io = IoConfig::default();
        io.mapped = 1 << PIN;
        // only add our pin: the touch pad's and the display's pins are mapped to other cores
        io.mode = IoConfigMode::SetOnly;
        bio.setup_io_config(io).map_err(|e| format!("mapping the pin: {e:?}"))?;

        let handle = unsafe { bio.get_core_handle(Fifo::Fifo0) }
            .map_err(|e| format!("FIFO0: {e:?}"))?
            .ok_or("no FIFO0 handle")?;
        let mut light = Light { tx: CoreCsr::from_handle(&handle), _bio: bio, _handle: handle, _grant: grant };
        // the program's first word is its pin mask
        light.push(1 << PIN)?;
        Ok(light)
    }

    /// Shows this red, green and blue.
    pub fn set(&mut self, (r, g, b): (u8, u8, u8)) -> Result<(), String> {
        // the light takes green first
        self.push(((g as u32) << 16) | ((r as u32) << 8) | (b as u32))
    }

    /// Queues one word for the BIO core, waiting for room in its 8-deep FIFO.
    fn push(&mut self, word: u32) -> Result<(), String> {
        let start = Instant::now();
        while self.tx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL0) >= 8 {
            if start.elapsed() > Duration::from_millis(200) {
                return Err("the BIO core stopped taking data".to_string());
            }
            xous::yield_slice();
        }
        self.tx.csr.wo(bio_bdma::SFR_TXF0, word);
        Ok(())
    }
}

// The bit timings are those of xous-core's ws2812b kernel (libs/bio-lib/src/ws2812.rs): a zero is 2
// quanta high and 7 low, a one is 7 high and 2 low. This one reads FIFO 0 (x16), sends each word as it
// arrives, and answers nothing.
//
// No immediate here has 16..20 in its low five bits and there is no lui/auipc (BIO errata "phantom
// rs2" and "phantom rs1"): a phantom read of x16 would take a word from our own FIFO.
#[rustfmt::skip]
bio_code!(light_kernel, LIGHT_KERNEL_START, LIGHT_KERNEL_END,
    "mv x4, x16",          // the pin mask
    "mv x26, x4",          // all GPIO actions touch only our pin
    "mv x24, x4",          // make it an output
    "mv x23, x0",          // low
"10:",
    "mv x10, x16",         // a colour: green, red, blue in bits 23:0
    "slli x10, x10, 8",    // the next bit to send is the top bit
    "li x11, 24",          // bits left
"31:",
    "blt x10, x0, 40f",    // top bit set: send a one
    "mv x20, x0",          // snap to the quantum, so high pulses are uniform
    // a zero: 2 high
    "mv x22, x4",
    "mv x20, x0",
    "mv x20, x0",
    // 7 low
    "mv x23, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "slli x10, x10, 1",
    "addi x11, x11, -1",
    "mv x20, x0",
    "j 50f",
"40:",
    // a one: 7 high
    "mv x22, x4",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    "mv x20, x0",
    // 2 low
    "mv x23, x0",
    "mv x20, x0",
    "slli x10, x10, 1",
    "addi x11, x11, -1",
    "mv x20, x0",
"50:",
    "bne x11, x0, 31b",
    // stay low long enough for the light to take the colour: 300 microseconds
    "li x14, 2017",
"70:",
    "addi x14, x14, -1",
    "mv x20, x0",
    "bne x14, x0, 70b",
    "j 10b"
);
