# Dabao case

A two-part, snap-together case for the bare Baochip-1x "Dabao" board (no pin headers), about
25 x 45 x 9 mm. Designed for a Bambu Lab A1 mini in PLA; any printer with a 0.4 mm nozzle should do.
A community design by BlocksIndia, shown on the Case tab of
[Dabao Workbench](https://blockindia-llc.github.io/ethereum-app/#case).

![Picture of the design](render.png)

## What it does

- **Base**: the board drops in and rests on two shelves under its long edges.
- **Lid**: presses on from above and holds the board down.
- **PROG and RESET**: each has a springy finger in the lid with a pin under it. They are about 27 mm
  apart, so "hold PROG, tap RESET, release PROG" works with two fingers of one hand. Both are labelled.
- **Touch pad PB1**: an open V-shaped slot on the side, so a bare fingertip reaches the pad. The slot
  also exposes the pad on each side of PB1 (GND and RUN).
- **USB-C**: a notch at one end with room for the plug's plastic body.
- **Keyring loop** on one corner (`loop_on = false` removes it).
- **Name underneath**: BLOCKSINDIA, sunk into the underside. Change `name_line1` and `name_line2` for
  your own, or set `name_on = false`. Letters available: A B C D E G H I K L N O P R S T U.

## Files

| File | What it is |
|---|---|
| `dabao_fit_test.stl` | Thin test tray and cover. **Print this first.** |
| `dabao_case_base.stl` | Base, already the right way up for printing |
| `dabao_case_lid.stl` | Lid, already upside down for printing |
| `dabao_case.scad` | The design (OpenSCAD). Every size is a named number at the top. |

## Print settings

- 0.4 mm nozzle, PLA, textured plate.
- **Layer height 0.20 mm** (the hinges and lettering are sized in 0.2 mm steps).
- 3 walls, 15% infill. **No supports, no brim.**
- Keep the parts the way they load: base with its floor down, lid with its outside face down.
- If the thin slots around the button fingers come out fused, set "Elephant foot compensation" to
  0.15 mm, or free them with a blade.

Rough print times: fit test under 15 minutes, base and lid about 15 to 20 minutes each.

## Fit test first

Print `dabao_fit_test.stl`. It gives a shallow tray and a thin cover.

1. Drop the board into the tray, USB connector into the notch. It should go in without force and
   barely slide around.
2. The small notch in the tray's side wall should sit exactly beside the PB1 pad.
3. Put the cover on (ribs down, inside the tray walls) and look straight down: the button tops should
   be centred in the two larger holes, the four board holes should line up with the four small holes,
   and the PB1 pad should fill the small rectangular slot.

If something is off, change one number at the top of `dabao_case.scad`:

| Problem | Number to change |
|---|---|
| Board too tight or too loose in the tray | `fit` (now 0.30) |
| Lid ribs too tight or too loose in the walls | `lip_fit` (now 0.12) |
| Lid comes off too easily, or is too hard to remove | `snap_h` (now 0.50), then `snap_hook` (now 0.4; smaller holds harder) |
| Lettering unclear | `label_bold` (now 0.22) |
| Button clicks by itself, or needs a deep press | `nub_gap` (now 0.15) |
| Button too stiff | `hinge_t` (now 0.8; try 0.6) |
| Board rattles up and down | `hold_gap` (now 0.10) |
| Lid sits on the USB connector | `head` (now 3.6) |

## What is checked and what is not

- All positions and the outline come from the official board file, `dabao_v3c.kicad_pcb` from
  <https://github.com/baochip/dabao> (commit `fa4b278`). The text on the back of the board in that file
  reads "v3e 02/26"; check that your board says the same.
- The fit test was printed and tried on a real board on 18 Nov 2026: board fit, PB1 notch and the
  cover's sighting holes were all good.
- The first full case was printed the same day: it fit well, but the lid came off too easily and the
  small lettering was unreadable.
- **Not printed yet: the version published here.** It has a firmer latch, bigger lettering, bevelled
  edges, the keyring loop and the name underneath. Treat it as untested until you have printed it.
- The USB connector height (3.26 mm) is from memory of the connector's datasheet, not from the board
  files.
- There is no version yet that leaves the pin rows open for headers or a display.

The case design is Apache 2.0, like the rest of this repository. The board design it was measured from
is by Baochip (bunnie), licence CERN-OHL-W-2.0.
