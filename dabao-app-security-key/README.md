# Security key for dabao

`dabao-security-key` turns a bare [dabao](../../xous-core/apps-dabao/README.md) (Xous on a Baochip-1x, no
screen) into a FIDO U2F security key: the kind of USB key a website asks you to touch when you sign in.
Touch pad `PB1` to approve.

It is a separate firmware from the Ethereum and Antelope signer in `dabao-app-eth-burner`. A board runs
one or the other.

**Test accounts only.** The test board is in developer mode, where anyone holding it can load another
program and read its secrets.

## What it does

* It shows up as a standard USB security key. Windows lists it as "HID-compliant fido".
* A website registers it and later asks it to sign a login. Both need a fresh touch on pad `PB1`.
* Nothing is stored per website. The key holds one secret; each site's key is worked out from that secret,
  the site's ID and a random number the site keeps for it (the "key handle"). A handle made for another
  site, or by another key, is refused.
* The secret is made by the chip's own random number generator on first boot and is never shown.
* It speaks U2F (also called CTAP1), not FIDO2. So it can be a second factor or a signing key for a site
  that doesn't ask for a PIN or a passkey stored on the device. A site that requires those can't use it.

## How it works

Two Xous processes, built from this one crate:

| | `u2f-key`, the front desk | `u2f-approver` |
|---|---|---|
| Talks to the host (USB) | yes | no |
| Puts the 64-byte reports together into messages | yes | no |
| Holds the secret, works out site keys, signs | no | yes |
| Reads the touch pad and decides "approved" | no | yes |

The front desk hands each U2F command to the approver through one message type (`src/ipc.rs`). The
approver registers for a single connection, which the front desk takes. Xous gives each process its own
memory, enforced by the chip's MMU, so a bug in the code that faces the host can't read the secret or skip
the touch. Built with xous-core's `keystore/single-client`, the keystore also refuses the front desk.

### The touch

The approver reads pad `PB1` (BIO pin 1) about fifty times a second and notes when a touch begins: the pad
untouched for a few readings, then clearly above its untouched level for a few.

A host asks for the same thing again and again while it waits. The first ask starts the wait; only a touch
that begins after it counts, and one touch approves one request. A finger already resting on the pad
approves nothing: it has to leave and come back. Until then the key answers "conditions not satisfied",
which is how U2F says "waiting for the user".

### What is stored

Three keystore application slots, 140 to 142 (the signer uses 132 and 133):

* the secret (32 bytes);
* a marker and a check of the secret, written last, so a half-written secret is never used;
* the signature counter. Every login carries a number that only goes up, so a site can notice a copied
  key. To spare the memory, the key stores a mark 64 ahead and writes again only when it gets there. After
  a restart it continues from the mark, so the number can skip but never repeats.

### The attestation certificate

A U2F registration has to carry a certificate that says who made the key. This one is self-signed and its
private key is in this repository (`src/attestation/`), so it proves nothing, and every build shares it,
so it doesn't identify a board either. A site that asks for attestation "none" never sees it.

## Build and test

With xous-core checked out next to `ethereum-app`, and the Xous toolchain installed:

```sh
./build.sh                      # host and device binaries (or ./build.sh emu / ./build.sh device)
cargo test --release            # framing, U2F commands, storage and counter

# emulator: starts the two processes and checks them with python-fido2, Yubico's FIDO library,
# which does the host side by itself and verifies every signature
tools/test_emulator.sh

# board image: the app paths must come before the flags. No generic-hid here: the key uses the
# dabao's stock USB (keyboard + FIDO + serial).
cd ../../xous-core
R=../ethereum-app/dabao-app-security-key/target/riscv32imac-unknown-xous-elf/release
cargo xtask dabao $R/u2f-approver $R/u2f-key --feature keystore/single-client
```

In the emulator a file stands in for the touch (`target/u2f-key-approve`, or `$U2F_KEY_APPROVE`), the
slots are a file (`target/u2f-key-store.bin`, or `$U2F_KEY_STORE`), and the reports travel over TCP port
7610 (`$U2F_KEY_PORT`).

After `cargo xtask dabao`, check that
`xous-core/target/riscv32imac-unknown-xous-elf/release/app-presign.img` is under 892,928 bytes: a larger
image is refused by the bootloader.

## Looking at a running key

Windows doesn't let ordinary programs open a FIDO device, so the key also answers on its USB serial port.
`tools/windows/dabao-key.ps1 -Cmd <command>`:

| Command | Answer |
|---|---|
| `ver` | the version |
| `status` | what each process found about the keystore, how many commands were answered and signed, and what the touch pad reads |
| `log` | the last things that happened ("register: waiting for a touch", ...) |
| `reboot` | restarts the chip into its bootloader, to load other firmware without pressing a button |

The console can't make the key sign anything.

## Limits

* **U2F only.** No PIN, no passkeys stored on the key, no FIDO2 (CTAP2) commands.
* **Nothing shows what is approved.** The touch says "yes" to whatever the host asked for. A real security
  key has the same limit; the browser is what tells the key which site is asking.
* **No backup.** If the board is lost or the slots are erased, every registration is gone.
* **Developer mode.** See the top of this page.
* The pin and BIO services are open to every process, as described for the signer.

## Layout

| Path | Role |
|---|---|
| `src/main.rs` | `u2f-key`, the front desk: USB, message framing, serial console |
| `src/approver.rs` | `u2f-approver`: loads the secret, answers the front desk |
| `src/ctaphid.rs` | CTAPHID: messages in 64-byte reports, channels (unit tested) |
| `src/u2f.rs` | U2F register, authenticate, version; site keys and key handles (unit tested) |
| `src/presence.rs` | the touch (device) or a file (emulator), and the "fresh touch" rule |
| `src/store.rs` | the three slots, the secret, the signature counter (unit tested) |
| `src/ipc.rs` | the one message between the two processes |
| `src/attestation/` | the attestation certificate, its key, and the script that made them |
| `tools/test_emulator.sh`, `tools/u2f_emulator_test.py` | the emulator test with python-fido2 |
| `tools/windows/dabao-key.ps1` | serial console client for Windows |
