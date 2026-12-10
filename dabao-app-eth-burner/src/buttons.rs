//! The buttons of a Waveshare Pico-LCD-1.3, read as plain inputs (feature `buttons`).
//!
//! Each button joins its pin to ground while it is pressed. The pads' own pull-ups hold them high
//! otherwise, so a button that is not wired reads as not pressed.
//!
//! | Display pin            | Dabao pad |
//! |------------------------|-----------|
//! | A, the green button (GP15) | PB2   |
//! | Y, the red button (GP21)   | PB3   |
//! | joystick up (GP2)          | PB4   |
//! | joystick down (GP18)       | PC3   |

use bao1x_api::iox::IoxHal;
use bao1x_api::{IoGpio, IoSetup, IoxDir, IoxEnable, IoxFunction, IoxPort, IoxValue};

const GREEN: (IoxPort, u8) = (IoxPort::PB, 2);
const RED: (IoxPort, u8) = (IoxPort::PB, 3);
const UP: (IoxPort, u8) = (IoxPort::PB, 4);
const DOWN: (IoxPort, u8) = (IoxPort::PC, 3);

/// Which buttons are down now.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Pressed {
    pub green: bool,
    pub red: bool,
    pub up: bool,
    pub down: bool,
}

pub struct Buttons {
    iox: IoxHal,
}

impl Buttons {
    pub fn new() -> Self {
        let iox = IoxHal::new();
        for (port, pin) in [GREEN, RED, UP, DOWN] {
            iox.setup_pin(
                port,
                pin,
                Some(IoxDir::Input),
                Some(IoxFunction::Gpio),
                Some(IoxEnable::Enable), // schmitt trigger
                Some(IoxEnable::Enable), // pull-up
                None,
                None,
            );
        }
        log::info!("buttons: green PB2, red PB3, up PB4, down PC3");
        Buttons { iox }
    }

    pub fn read(&self) -> Pressed {
        let down = |(port, pin): (IoxPort, u8)| matches!(self.iox.get_gpio_pin_value(port, pin), IoxValue::Low);
        Pressed { green: down(GREEN), red: down(RED), up: down(UP), down: down(DOWN) }
    }
}
