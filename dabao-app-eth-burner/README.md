# Ethereum burner for dabao

`eth-burner` is an Ethereum signer for a bare [dabao](../../xous-core/apps-dabao/README.md) (Xous on a
bao1x, no screen): a burner wallet with no PIN and no recovery phrase, which signs only when the pad
`PB1` is touched.

On this branch, `mpc-signer`, two boards can also share one key, so that neither holds all of it: see
[Seedless Remote MPC signer: a wallet with no seed phrase](#seedless-remote-mpc-signer-a-wallet-with-no-seed-phrase).

![Nothing signs until you touch the board: the computer asks over USB, you touch a bare pad, the chip signs](docs/02-touch-to-confirm.png)

## Where this comes from

This repository is a fork of [btchip/ethereum-app](https://github.com/btchip/ethereum-app), the Universal Ethereum Signer. The first
signer for a bare dabao (version 0.1.0: firmware, USB protocol and Python client) and the shared
`common-eth-signer` library are btchip's work.

BlocksIndia added: touch to confirm on pad `PB1` (0.3.0), the split into a front desk and an approver
(0.4.0), the sealed keystore (0.5.0), the bootloader verification record, the browser page, the
build-from-scratch steps and the Windows host scripts. On this branch: the Seedless Remote MPC signer (0.8.0 to
0.10.0) around the Zcash Foundation's FROST library, its browser page and its Bitcoin test-network proof.

## Why open hardware

We verify our software. We still take our chips on faith.

Every wallet, password manager and secure login rests on a chip that nobody outside the manufacturer can
inspect. The code on top can be open source and audited line by line, and it still runs on a black box. If
the silicon has a flaw or a backdoor, no amount of software review will find it. Open hardware changes the
question from "do you trust the vendor?" to "can you check?"

![Layer by layer: a typical secure chip is closed below the application; the Baochip-1x with Xous can be checked at each layer](docs/01-can-you-check.png)

The Baochip-1x that this signer runs on is a RISC-V microcontroller where that checking is possible at each
layer:

* The chip's design source is published.
* The package lets you image the silicon under infrared light and compare it with that design.
* The bootloader can be rebuilt from source and matched, hash for hash, against what the chip reports.
  This was done for the test board: [docs/VERIFICATION.md](docs/VERIFICATION.md).
* The operating system, Xous, is open and written in Rust.

It isn't entirely open: some third-party blocks inside the chip are closed, and they are documented as
closed. The left column of the picture is a generalisation; some commercial chips publish more than that.

What this signer adds on top is small and concrete:

* The private key is made by the chip's own hardware random number generator and never leaves it.
* Nothing is signed until a finger touches a bare pad on the board. No part is added: one of the chip's I/O
  co-processor (BIO) cores measures the touch.
* No touch within 15 seconds, and the request is refused.

It runs on a real board. A transaction signed by it is confirmed on the Sepolia test network:
[`0xdd4a2bfe…e7835b84`](https://sepolia.etherscan.io/tx/0xdd4a2bfe3d43b7757218c0c065b9a6da3c3ac6c1536d0fe2f421af15e7835b84)
(signed with 0.1.0, before the touch was required).

What it does not do yet: show what is being signed. The touch says "sign", not "sign this". A display is
the next step.

The pictures in `docs/` are illustrations, not photographs of the board or of its silicon.

## How it works

The host talks to it over a single vendor-defined USB HID interface (xous-core's
`--feature usb-bao1x/generic-hid`, on its `dabao-burner` branch) or, in the emulator, over a TCP socket.
Messages are `length (u32 BE) || type || CBOR`; see [`protocol.cddl`](protocol.cddl).

* On the first boot it creates a random seed (32 bytes of BIP-39 entropy, the equivalent of a 24-word
  phrase) from the chip TRNG: the TRNG service and the kernel's hardware entropy pool, mixed with SHA-256.
  It is stored in keystore application slots 132 (entropy) and 133 (`ETHBURN1` and a SHA-256 check,
  written last); later boots load it.
* The seed is never shown or exported: whatever the burner holds can't be recovered elsewhere.
* get-version and get-address (any path) are answered at once. Transactions, EIP-712 typed data and
  EIP-191 messages are signed only after a touch on pad `PB1`, see [Touch to confirm](#touch-to-confirm)
  (a request whose `address` isn't this key is refused at once, without waiting). **The touch says "sign",
  not "sign this": nothing shows what is being signed. Test networks and small amounts only.**
* The address at `m/44'/60'/0'/0/0` is logged at boot (serial console).
* In the emulator the seed lives in a host file, `target/eth-burner-seed.bin` in this crate or
  `$ETH_BURNER_SEED`; delete it for a new burner. On the device a new seed needs slots 132..133 erased.

## Touch to confirm

A signing request waits up to 15 seconds for a fingertip on the bare pad `PB1` (BIO pin 1); no part is
added to the board. A BIO core measures how long the pad takes to charge through its pull-up
(`bio-lib`'s captouch), which a finger makes longer.

* The untouched level is measured when the request arrives, so a finger already on the pad approves
  nothing: it has to leave and come back. On a dabao the pad idles at a steady 49 (51 at most) and a
  fingertip reads 55 to 200; three readings in a row above idle + 10 % (at least 5) make a touch.
* No touch in time: error 1 (`user-rejected`), with what the sensor saw in the message.
* If the sensor can't be set up, every signing request is refused with error 6 (`not-ready`).
* In the emulator a file stands in for the touch: create `target/eth-burner-approve` in this crate (or
  `$ETH_BURNER_APPROVE`) after the request is sent; it is removed when used, and one created earlier
  doesn't count. `ETH_BURNER_CONFIRM_MS` changes the 15 s.

Two development commands (see `protocol.cddl`) help on a board without a serial console:
`probe-confirm` returns the lowest and highest sensor reading of the next half second, to find the pad
and tune the level, and `reboot` restarts the chip, which lands in the bootloader's mass storage mode so
new firmware can be copied without pressing a button.

## Two processes

The signer is two Xous processes, built from this one crate:

| | `eth-burner`, the front desk | `eth-approver` |
|---|---|---|
| Talks to the host (USB HID) | yes | no |
| Parses the framing; answers get-version | yes | no |
| Holds the seed, derives keys, signs | no | yes |
| Reads the touch pad and decides "approved" | no | yes |

The front desk hands each request to the approver through one message type (`src/ipc.rs`): a buffer
holding the request as it came from the host, lent while the approver works on it and returned holding
the answer. The approver registers its name with xous-names for a single connection, which the front desk
takes, so no third process can get one.

Xous gives each process its own address space, and on the bao1x the chip's MMU enforces it. The code that
faces the host is the code most likely to have a memory-safety bug; in one process, such a bug could read
the seed or jump past the touch check. Split this way it can only do what the front desk can do: ask the
approver to handle a request, which for a signature still waits for a finger on the pad.

### The keystore, sealed

Separate memory is not enough by itself. On a stock dabao image the keystore registers for unlimited
connections (the `baosec` configuration limits it to a known list), and the application key slots have no
per-process check: a front desk that was fully taken over could connect to the keystore and read slots
132..133, the seed, without going through the approver.

Our xous-core fork adds a keystore feature, `single-client`
([branch `dabao-keystore-single-client`](https://github.com/BlockIndia-LLC/xous-core/tree/dabao-keystore-single-client)):
the dabao's keystore then accepts one connection. The approver makes it at boot, before it starts
answering the front desk, and xous-names refuses every later request. On this image nothing else uses the
keystore.

The `status` command shows it from the board. At boot the approver tries a second connection, and the
front desk tries a first one, as a taken-over front desk would:

| Image | Approver | Front desk |
|---|---|---|
| stock keystore | connected, but this keystore accepts other processes too | the keystore ACCEPTED a connection |
| `--feature keystore/single-client` | holds the keystore's only connection | the keystore refused a connection |

Both rows were read from the test board (0.5.0).

What the split still does **not** do:

* **The pin and BIO services are open.** They register for unlimited connections too: a front desk that was
  taken over could reconfigure pad `PB1` through `bao1x-hal-service` and disturb what the touch sensor
  reads. Not addressed.
* **Trust on first use.** The seal holds because the approver connects before anything else can ask. A
  process that got to the keystore first would hold the one connection instead; the approver would then
  wait for ever and nothing would be signed.
* **It doesn't show what is signed.** The front desk passes on whatever the host sends; a touch approves
  it unseen.
* A bug in the approver itself is still fatal. It is the smaller part: it never parses the HID framing,
  but it does decode the request it is asked to sign.

So the seed is out of the front desk's reach by both routes, memory and keystore, and the split is the
structure that a display owned by the approver would complete.

## Seedless Remote MPC signer: a wallet with no seed phrase

Branch `mpc-signer` (0.10.0) adds threshold signing, the kind of multi-party computation (MPC) that
wallets use. One signing key is split into shares: each Dabao
board holds one, and a browser can hold one too. **Any two shares sign together; one share alone can do
nothing.** The whole key never exists anywhere, not while it is created and not while it signs, so there
is no seed phrase to write down and nothing a thief can copy from one place.

What comes out is one ordinary Schnorr signature (BIP-340), the kind Bitcoin Taproot uses. Nobody who
checks it can tell that more than one device made it.

**Try it: <https://dabao.blocksindia.com/mpc.html>.** The page's three-party demo runs without boards.
With boards you need two, each with the Seedless Remote MPC signer firmware; the page links the
[ready-made files](https://github.com/BlockIndia-LLC/ethereum-app/releases/tag/shared-key-v0.10.0) and
checks a download against their fingerprints.

It ran on real boards: two boards and a browser made a 2-of-3 key, and two of its shares signed a
transaction that Bitcoin's Signet test network confirmed in block 333866:
[`9b02cf48…148a7fb8`](https://mempool.space/signet/tx/9b02cf48df4a29c5dca6679c475d9a23a311790e3cce49ae079cfe90148a7fb8).
The network itself checked that signature.

### How it grew

This was not designed in one piece. Each step below was built, tried on the boards, and its limit is
what led to the next one. It stands on the signer this branch started from: a board that signs only when
touched, with its key out of reach of the part that faces the computer (see the sections above).

| | Step | What showed it works | What was still wrong |
|---|---|---|---|
| 1 | **Two boards, one key** (2 of 2). [`96b5170`](https://github.com/BlockIndia-LLC/ethereum-app/commit/96b51703ec3ec4d26d5c5a3f8ff95813f6beab6f), Dec 5 | Two boards made a key and signed; a separate verifier accepted the signature | Lose one board and the key is gone. The first build was also too big for the chip, so Ethereum signing had to come out of this firmware |
| 2 | **Three shares, any two sign** (2 of 3). [`3969314`](https://github.com/BlockIndia-LLC/ethereum-app/commit/3969314388d43f821e71b355d3778c44e36485ba), Dec 5 | One board unplugged, the other board and a software party still signed for the same key | Working this step out showed that a computer carrying plain messages between three parties would learn the key. Encryption between the parties and the setup check were added before any 2-of-3 key was made |
| 3 | **The browser as a party.** [`9615253`](https://github.com/BlockIndia-LLC/ethereum-app/commit/9615253944321c5dfa3679ddcab8b7e0e349e023), Dec 5 | The board's own signing code, built for the browser, made a key with two boards and signed, from a web page with nothing installed | The only judge of a signature was our own verifier |
| 4 | **A Bitcoin address.** [`ef434bf`](https://github.com/BlockIndia-LLC/ethereum-app/commit/ef434bfdfbc5791dbcc4d1c09a006692ea47d7a4), Dec 5 | The Signet transaction above: the network checked the signature | Everyone who signs had to be at one computer |
| 5 | **A signer in another place**, over public Nostr relays. [`37c336e`](https://github.com/BlockIndia-LLC/ethereum-app/commit/37c336ef18ec763eea0d75a33cdce8f8f99a0d32), Dec 7 | Two boards in two browsers, talking only through the relays, signed a text; the invited side read the request and approved it first | Tried on one PC only, not yet from two networks. Key creation still needs everyone at one computer |
| 6 | **The same key as a Nostr account**: two shares sign a public note. Dec 9 | The two boards signed a note, a touch on each, and both relays took it: [`22f1cfd0…`](https://njump.me/note1ytcul58ycnc0jrj96mu36tt6y5kddz2nqyrkre28ksu0jh8umfwq6j5qqh). Read back from a relay, its id and signature check | One key used two ways: the account and the Bitcoin address can be linked, and the same shares control both |
| 7 | **The board shows what it signs**, on a small display, before the touch. Branch [`mpc-screen`](https://github.com/BlockIndia-LLC/ethereum-app/tree/mpc-screen), firmware 0.11.0, Dec 9 | On the board with the display: a text, a Nostr note and a Signet payment each read on the display, then signed with the other board. The payment: [`3682f1d1…`](https://blockstream.info/signet/tx/3682f1d18d2b850b20fa27233e62fca14dd9228b3d1218d3951de238e30fb696) | One display between two boards: the other board still signs unseen. Refusals are tested in code, not yet on the board |
| 8 | **A status light**: one RGB light says what the board is doing. Branch [`mpc-light`](https://github.com/BlockIndia-LLC/ethereum-app/tree/mpc-light), firmware 0.12.1, Dec 10 | On the board with the display: blue when idle, amber while it waits for a touch, green after one, red after none. Display, light and touch pad each run on their own BIO core | Tested on one board. The colours say that something is asked and how it ended, not what is asked: that is the display's job |
| 9 | **Buttons**: green approves, red refuses, the joystick scrolls. Branch [`mpc-buttons`](https://github.com/BlockIndia-LLC/ethereum-app/tree/mpc-buttons), firmware 0.13.0, Dec 10 | On the board with the display: a request refused with red, one approved with green and no touch, and a text longer than the display scrolled to its end before green would approve | One board has the buttons. A payment longer than the display has not been tried on the board |

Between steps 4 and 5 the page went public (Dec 6): it is served from
<https://dabao.blocksindia.com/mpc.html>, the firmware has a release, and the page checks a download
against it.

What it still cannot do is under [Limits](#limits). Next: a second split key on the boards, so the
identity and the money are held by different keys.

### How it works

The signing scheme is FROST over secp256k1, from the Zcash Foundation's `frost-secp256k1-tr` crate
(2.2), 2 of 2 or 2 of 3. This repository adds the part around it: the board's side of the protocol
(`src/mpc.rs`), the touch, the storage, the checks below, and the hosts that carry the messages.

The computer only carries messages between the parties. Each board checks what it is given:

* **No dealer.** The key is created by the parties together (`keygen-1` to `keygen-3`). No device ever
  holds all of it, not even for a moment.
* **The one secret message is encrypted.** During key creation each party sends every other party a
  secret contribution to that party's share. With three parties, a computer that could read those would
  learn the key. Each is encrypted to its recipient (a one-time ECDH key on secp256k1, then
  ChaCha20-Poly1305), so the computer in the middle carries bytes it cannot read.
* **A setup check.** Every party ends key creation with a short hash of the key and of everything every
  party published. If the computer swapped anything on the way, the parties' checks differ. Compare them
  once (`mpc-status`; the page and the script do it for you).
* **A touch on each signing board.** A board stores a new share only after a touch (`keygen-3`), and
  takes part in a signature only after a touch (`sign-1`). It then completes the signature (`sign-2`)
  only for the message it was touched for.
* **A nonce is used once.** `sign-2` consumes it, whether it succeeds or not.

A signature is for the shared key itself or, if the request asks, for the key's Taproot output key
(BIP-341, key path only, as BIP-86 derives it). That is the key behind an ordinary `bc1p…` or `tb1p…`
address, which is how the shared key spends Bitcoin.

The share is kept in the board's keystore: application slot 160 (a header, written last) and slots 161
to 180. It survives a reflash. On the board, each step of key creation took 50 to 110 ms and each
signing step 65 to 90 ms.

### Commands

Added to the custom messages of `protocol.cddl`'s framing (`length || type 0x02 || CBOR map`). In a
request, key 1 is the command, 2 is a party number or bytes, 3 a list of other parties' messages, 4 the
number of parties and 5 is `1` for a Taproot signature.

| Command | | Needs a touch |
|---|---|---|
| 16 `mpc-status` | does this party hold a share, which one, and its setup check | no |
| 17 `keygen-1` | start key creation as party *n* of 2 or 3 | no |
| 18 `keygen-2` | take the others' first messages; answer with one encrypted message for each | no |
| 19 `keygen-3` | take those; store the share; answer with the shared public key and the setup check | yes |
| 20 `sign-1` | agree to sign this message; answer with a one-time commitment | yes |
| 21 `sign-2` | take the signing package; answer with this party's part of the signature | no |
| 22 `package`, 23 `combine` | public arithmetic any party can do for the host: build the signing package, join the parts into the signature | no |

### Three places the same code runs

`src/mpc.rs` is one implementation, built three ways:

* **On the board**, inside the approver process, behind the same touch as the Ethereum signer. Build
  with the feature `mpc-only`: it leaves out Ethereum signing with the board's own key, because both
  together do not fit the Dabao's application area (892,928 bytes).
* **In the browser**, as WebAssembly (`mpc-wasm/`, 296 KB, no bindings generator). This is the page's
  own share. It is kept in the browser's storage for the site, which is **not** sealed like a board's
  share: clearing the site's data deletes it, and anything that can run script on that site can read it.
* **On a computer**, as `mpc-party`, for tests only: it keeps its share in a plain file and approves by
  itself.

```sh
# the board image (in the codespace, next to xous-core)
cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x,mpc-only
cd ../../xous-core
R=../ethereum-app/dabao-app-eth-burner/target/riscv32imac-unknown-xous-elf/release
cargo xtask dabao $R/eth-approver $R/eth-burner --feature usb-bao1x/generic-hid --feature keystore/single-client

# the browser's party: copy the result to tools/web/mpc.wasm
cd mpc-wasm && cargo build --release --target wasm32-unknown-unknown

# the unit tests, and the software party
cargo test --release mpc
cargo build --release --bin mpc-party
```

The unit tests in `src/mpc.rs` run whole key creations and signatures between parties in memory. Among
them: any two of three sign for the same key, one share alone signs nothing, a computer in the middle
changes the setup check, nothing is signed without a touch on each board, a board signs only the message
it was touched for, and a nonce is used once.

### The page

`tools/web/mpc.html` (with `mpc.js`, `secp.js`, `btc.js` and `mpc.wasm`) does the computer's part in
Chrome or Edge: it finds the boards over WebHID, carries the messages, and checks every signature itself
with its own small BIP-340 verifier, which shares no code with the signing parties.

* **Create a shared key** between the boards that are plugged in and the browser.
* **Sign with two shares**, any two.
* **Prove it on Bitcoin's test network** (Signet or Testnet4): the page shows the key's Taproot address,
  looks up its coins, builds a transaction that sends them back to the same address with a short note,
  has two shares sign it, and sends it. It talks to mempool.space for the coins and the sending (or to blockstream.info, if
  mempool.space can't be reached), which
  learns the address and the transaction, both public anyway.
* **Try it without boards**: three parties in the page.
* **A signer in another place** (see below).

`tools/web/test/btc.test.mjs` checks the page's Bitcoin code (address, transaction, the hash that is
signed) against the test vectors published with BIP-341, and the verifier against BIP-340's:
`node tools/web/test/btc.test.mjs wallet-test-vectors.json`.

### A signer in another place

The two shares that sign need not be at one computer. One page invites: it makes a link with a one-time
secret after the `#` (browsers never send that part to a server). The other person opens the link on
their own computer, with their own board. From then on the first page can ask the second to sign, and
the second passes the request to its board only after its owner has read it and clicked Approve; a
board then asks for its touch as usual.

* **Carrier: public Nostr relays** (`tools/web/nostr.js`, nos.lol and relay.primal.net). Each side
  signs its relay events with a throwaway key made for the session. Every note is encrypted with
  AES-256-GCM under a key derived from the link, one key per direction. A relay cannot read or forge a
  note. It can delay or drop one, and it sees each side's network address.
* **The guest's page checks what it is asked to sign.** For a text it compares the text with the
  bytes. For a Bitcoin transaction the asker sends the transaction, and the guest's page works out the
  hash again and shows the amounts, the addresses and the fee. A request that does not match is refused
  without asking. The guest only ever passes on four commands: version, status, sign 1 and sign 2.
* **A request is acted on once.** The asker repeats a request until it is answered, because relays
  keep no copy of these notes; the guest remembers each request's number and never runs one twice.
* **Limits.** Both pages stay open and each board stays plugged in until the signature is done: a
  board keeps its half-finished signature in memory only. Whoever has the link can ask the guest to
  sign, so it goes to one person, privately. Key creation still needs all parties at one computer.
* The relay notes are this page's own format, not NIP-44 or NIP-59, and not compatible with FROSTR or
  Keep, two existing projects that coordinate FROST signing over Nostr.

`node tools/web/test/nostr.test.mjs` checks the relay signing against BIP-340's vectors and the
account names against NIP-19's examples; with `live` it also checks notes other people posted, posts
one of its own, and sends one note each way through the public relays.

### The same key as a Nostr account

Nostr signs its notes with BIP-340 Schnorr, the signature the parties already make. So the shared
key is also a Nostr account, with no change on the board: the account is the key's x-only public
key (shown as an `npub`), a note is a kind 1 event, and the message two shares sign is the event's
id. Step 5 of the page does this and gives the finished note to the two relays. A signer in another
place is shown the note's words, and their page works the id out again from those words before it
lets them approve.

This is one key used two ways, not two keys. The Bitcoin address comes from the key adjusted by a
Taproot tweak, so a signature for a note is no signature for the address, and the other way round.
But the address can be worked out from the account by anyone, and the same shares control both. A
separate split key for identity needs a second key slot on the boards; that is the next step.

### What the board shows

Firmware 0.11.0, built with the `screen` feature, puts every request on a Waveshare Pico-LCD-1.3
(240x240, driven by one BIO core; wiring and limits of the display itself are in `src/screen.rs`)
before the touch pad is watched. If the request can't be put on the display, the board does not ask
for a touch.

What is shown is worked out by the board, not taken from the computer:

| Asked to sign | What the computer sends as well | What the board does | On the display |
|---|---|---|---|
| A text | nothing more | signs the text itself | the text; a long one is cut, and says so |
| A Nostr note | the note as Nostr hashes it | hashes it, and refuses if that is not the message; reads only a plain note (kind 1, no tags) of its own key | `POST PUBLIC NOTE` and the note's words |
| A Bitcoin payment | the transaction and the coins it spends | works out the BIP-341 message, and refuses if that is not the message | `SEND TEST BITCOIN`, each output (an address in full, or "back here" for the key's own address, or the note), and the fee |
| Anything else | nothing more | signs it | the 32 bytes themselves, or the SHA-256 of a longer message |
| A new key share | | | that it replaces the share, and the setup check |

A payment that does not fit the ten lines, or has an output the board can't name, is refused whole
and not shown in part. Addresses are always written in the test networks' form (`tb1...`): the
message a Bitcoin signature is for does not say which network it is.

The request field for this is key 10 of sign step 1. A board without the display, an older board and
the browser's party ignore it, so a board on 0.11.0 signs with a board on 0.10.0.

```sh
cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x,mpc-only,screen
```

The two programs are 750,336 bytes of the 892,928 a Dabao has for them.

### A status light

Firmware 0.12.1, built with the `light` feature, drives one WS2812 light (a LilyPad Pixel, or any
single WS2812B) from a BIO core. It works with or without the display.

| Colour | The board is |
|---|---|
| Blue | idle |
| Amber | waiting for a touch |
| Green | done: approved, signed or stored |
| Red | not approved, or something failed |

Green and red last five seconds, then the light is blue again (firmware 0.13.1). A light still
green from an hour ago would look like something just approved. If a new request comes within the
five seconds, the light goes amber and stays amber.

From firmware 0.13.2 the display does the same: SIGNED, REFUSED or NOT APPROVED stay for those five
seconds, then it shows READY again with the share it holds. That includes APPROVED: a board that
waits longer than five seconds for the other signer shows READY, then SIGNED.

| Light | Dabao pad |
|---|---|
| + | 3V3 |
| - | GND |
| DI | PB5 |

The light is made for 5 V. At 3.3 V it is dimmer and it works, and the data line needs no level
shifter.

A Baochip-1x has four BIO cores and four FIFOs between them and the main processor. The touch pad has
FIFO 3 and the display has FIFOs 1 and 2. xous-core's own WS2812 driver also wants FIFOs 1 and 2, so
`src/light.rs` is a smaller one that needs only FIFO 0: one light, each colour sent as it arrives, and
nothing reported back. Its bit timings are xous-core's.

The touch pad is started last, because of a mistake in xous-core's HAL. A touch pad's BIO core takes
its clock from the pad's own pin. In `libs/bao1x-hal/src/bio_hw.rs`, `apply_config` for core 3 masks
the "uses an outside clock" bits with `0xb0111`, where `0b0111` is meant, and so switches the outside
clock off for cores 1 and 2 as well. With touch pad, light and display, the display took core 3: the
pad then read one number, touched or not, and nothing could be approved. Firmware 0.12.0 had this.
Started last, the pad has core 3 and nothing is set up after it.

```sh
# a board with the display and the light
cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x,mpc-only,screen,light
# a board with the light alone
cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x,mpc-only,light
```

With both, the two programs are 754,432 bytes.

### Buttons: yes, no, and read to the end

Firmware 0.13.0, built with the `buttons` feature, reads four of the display's controls. The colours
are those of [wedgie](https://wedgie.dev/), which uses the same display: green is yes, red is no.

| Control | What it does |
|---|---|
| Green button (A) | Approves |
| Red button (Y) | Refuses at once: REFUSED on the display, the light red, no 15 second wait |
| Joystick down, up | Moves a request that is longer than the display by one line |
| Touch pad | Approves, as on a board without buttons |

Three rules:

* **Read to the end.** A request longer than the display's ten lines keeps its last line, the
  prompt, for the end. Until then the bottom line reads "Joystick down: more", and neither green nor
  the touch pad approves.
* **A button that is held down does nothing.** A button counts once the board has seen it up after the
  request arrived, and then down for two readings. A shorted wire approves nothing.
* **Scrolling starts the 15 seconds again.**

With buttons a request may be 40 lines. A note is shown whole where it was cut to six lines, and a
payment with more lines than the display is scrolled where it was refused.

A button joins its pin to ground while it is pressed. The pads' own pull-ups hold them high, so there
are no other parts, and a button that is not wired reads as not pressed. Four more wires, from the
display to the Dabao. The display's holes are counted from its USB end, on the strip marked 1 or the
strip marked 40:

| Control | Display hole | Pico pin | Dabao pad |
|---|---|---|---|
| Green button (A, GP15) | 20 on the "1" strip | 20 | PB2 |
| Red button (Y, GP21) | 14 on the "40" strip | 27 | PB3 |
| Joystick up (GP2) | 4 on the "1" strip | 4 | PB4 |
| Joystick down (GP18) | 17 on the "40" strip | 24 | PC3 |

A Dabao has the Pico's outline but no pins 17 to 24, so the display cannot simply be plugged on: the
green button and joystick down sit on pins it does not have.

```sh
cargo build --release --target riscv32imac-unknown-xous-elf --features board-dabao,bao1x,mpc-only,screen,light,buttons
```

The two programs are then 758,528 bytes.

### Tested

On two Dabao boards, from a Windows PC:

* 2 of 2: two boards made a key and signed (`tools/windows/dabao-mpc.ps1`); the signature was checked
  by a separate verifier (`bip340-verify.ps1`).
* 2 of 3 with two boards and the software party: key made, all three setup checks the same. Then one
  board was unplugged, and the other board and the software party signed for the same key.
* 2 of 3 with two boards and the browser, from the page in Chrome: key made and messages signed.
* The Signet transaction above: 10,000 sat in, 9,698 sat back to the same address, with the note
  "Signed by 2 of 3 Dabao shares".
* A signer in another place, with two boards: one board in Chrome and the other in Edge on the same
  PC, talking only through the public relays. A text was signed, each board touched in its own
  window, and the signature checked as valid. With two browser shares in two tabs: a request
  refused, and a Bitcoin transaction shown, approved and signed. Not yet tried from two different
  networks, and no Bitcoin transaction has been sent this way with boards.
* A Nostr note signed by the two boards, both plugged into one PC, a touch on each (Dec 9). Both
  relays took it. Read back from a relay by a separate script, its id and signature check:
  `22f1cfd0e4c4f0f90e45d6f91d2d7a252cd68953010761e547b438f95cfcda5c`, posted as
  `npub1zyxsfdhpwfyt5zuumpsg6ztren6g95nvtcg8f53yze9q7xdw75vqeuk4qx`. It says "Signed by 2 of 3
  shares of a key that never existed in one place. Dabao, Seedless Remote MPC signer."
  [Read it](https://njump.me/note1ytcul58ycnc0jrj96mu36tt6y5kddz2nqyrkre28ksu0jh8umfwq6j5qqh).
* The display (Dec 9), on one board with firmware 0.11.0 and the display, signing with the other board
  on 0.10.0. The share was still there after the new firmware was installed. A text was read on the
  display and signed; the signature checks. A Nostr note's words were read and the note posted:
  `d7de147a604c40ca8adcb43e2b9f3df8c7651935102e829a27d109b234089557`. A Signet payment was read
  (the note, 8,037 sat back to the same address, fee 1,963 sat of a 10,000 sat coin) and the network
  accepted it:
  [`3682f1d18d2b850b20fa27233e62fca14dd9228b3d1218d3951de238e30fb696`](https://blockstream.info/signet/tx/3682f1d18d2b850b20fa27233e62fca14dd9228b3d1218d3951de238e30fb696).
* The light (Dec 10), on the board with the display, firmware 0.12.1, signing with the other board on
  0.10.0. The share was still there after the new firmware was installed. Blue at rest. A text was
  asked: amber, the text on the display, a touch, green, and the signature was accepted. Asked again
  and not touched: red after the 15 seconds, and NOT APPROVED on the display. The pad rests at 83 and
  a finger reads 100 to 400. The build with the light alone has not been run on a board.
* The buttons (Dec 10), on the same board with firmware 0.13.0 and a new key. First with no button
  wired: the board worked as before. Red: REFUSED on the display at once and the light red. Green: a
  text signed with no touch on the pad, and the signature accepted. A text of 240 letters: green did
  nothing until the joystick had brought the last line onto the display, then it signed.
  Not tried on the board: a request left to time out, and the refusals (other words than the ones
  signed, a payment that does not fit); those run in the unit tests. A payment to another address
  has only been laid out in the unit tests: the page does not make one.
* The light going back to blue (Dec 10), on the same board with firmware 0.13.1. The share was
  still there. Green after an approval, red after a refusal, and each time blue again about five
  seconds later. Not tried on the board: a new request inside the five seconds; that runs in the
  unit tests.
* The display going back to READY (Dec 10), on the same board with firmware 0.13.2. The share was
  still there. After an approval and after a refusal the result stayed about five seconds, then
  the display showed READY and the light was blue. Not tried on the board: a new request inside
  the five seconds. The unit tests check that the board is told to go back to rest, not the
  timer itself.

Without boards:

* A Nostr note signed by two browser shares in two tabs, one of them asking through the relays. Both
  relays took it, and read back from a relay its id and signature check:
  `e28c8b62aa1599ef4431c2a84af0c63da19a30d300409379b669f9e875b3549b`. With boards, a note has not yet
  been signed with one of them in another place.

### Limits

* **A board without a display cannot show what it signs.** A touch approves a message unseen; for
  Bitcoin that message is a hash. A compromised computer could ask for a different one. Firmware 0.11.0
  with a display fixes this for the board that has one (see "What the board shows"); with one display
  between two boards, the other still signs unseen. The display cannot answer, so a display that is
  unplugged or miswired goes unnoticed: it is something to read before touching, not a lock.
* **A lost share cannot be replaced.** A 2-of-3 key keeps working with one share lost, but there is no
  way yet to make a new third share. Lose two and the key is gone.
* **The browser's share is the weak one**, as said above. In a real setup the third share would be on a
  third board, or with a service.
* **The setup check has to be compared.** The boards cannot see each other. If nobody compares the
  checks after key creation, a computer in the middle during key creation goes unnoticed.
* A computer that withholds messages can stop a signature. It cannot forge one.
* The whole thing is new code, not audited. Test networks and test money only.

### Changing to a new key (firmware 0.14.0)

A key that has held money for a long time can be replaced by a fresh one. Neither key is ever in
one place. From firmware 0.14.0 a board keeps two shares side by side: the one in use, and a
"next" one. Step 6 of the page does it in four parts:

1. **Create the next key.** Every party stores a share of a new key beside the one in use
   (`KEYGEN` with `11: 1`). The key in use still signs.
2. **Test it.** Two parties sign a message with their next shares. The display says
   "With the NEXT key". A board touched for one key refuses to sign with the other.
3. **Move the coins.** The key in use signs a payment from its address to the next key's address,
   once per coin, up to 8 coins at a time. The display reads the amount as going to
   "this board's next key", because the board worked the address out itself.
4. **Use the next key.** Each board shows USE THE NEXT KEY and the next setup check, and after a
   touch switches with one write and erases the old share (command 24).

A board has the room: one share takes 21 of the 1,536 storage slots it offers to applications.
Two things this does not do. The Nostr account is the key, so the account does not follow. And a
Taproot address shows its public key from the moment coins arrive, not only when they are spent:
changing keys shortens the time one exposed key holds money, it does not hide the key.

What is checked, and what is not:

* 30 unit tests of the board's code pass, among them a change done twice in a row and the old
  share read back as zeros.
* `node tools/web/test/rotate.test.mjs` runs the page's three-party demo with the browser build of
  the board's code: next key created, both keys sign for themselves only, change, old shares gone.
  The same demo runs from the page's "Run the three-party demo" button.
* Board Green runs 0.14.0, kept its share through the update, and answers "holds no next share".
* On two boards and this browser (Dec 11, Board Green with a display and Board Black without,
  both firmware 0.14.0): a new 2-of-3 key, then parts 1 to 3. The next key was stored beside the
  key in use and signed a test message. Then Board Green (share 1) and Board Black (share 2)
  moved a 5,000 satoshi coin on Testnet4 from the key in use
  (`tb1pmp7txmw8kjnl3wd3awzfc98mec27e454t40gqqnntzru6kty654qxfkwg7`) to the next key's address
  (`tb1p4rsd85fshk0gheaua5kpn9z0wu0hhzctlxv75chkseu498e7899qfq56ks`), fee 222:
  [5496c10e…ec6deec1](https://mempool.space/testnet4/tx/5496c10e3d38954b2c12cee7f55f0b87a2e1b6a0b14a16d847c86388ec6deec1).
  Then part 4: each party changed to the next key after a touch. Read from the boards afterwards
  with `dabao-mpc.ps1 status`, not through the page: both hold shares of
  `02cf00018ad2201bbacc3dc2b7f5eae743816024ed87fa7fb45490ba94cdfc862c` (setup check
  `d37709bcd7bf4403`), whose address is the one the coin went to, and both answer "holds no next
  share". The two boards then signed a message with the new key. Board Black has no display: its
  owner approved by touch without seeing what the board was asked. Not tried on boards: a change
  that stops halfway and is finished later, and more than one coin.
* All parties must be at one computer; a signer in another place can't take part.

### What could come next

Two features that are not built. Both are in the FROST library this signer already uses
(`frost-secp256k1-tr` 2.2, modules `keys::repairable` and `keys::refresh`), so neither needs new
cryptography, only the requests on the board and the steps on the page.

* **Replace a lost share.** The two holders that are left help a new board to a share of the same
  key. Each does a small sum and passes sealed numbers on; the whole key is still never in one
  place. The key, the Bitcoin address and the Nostr account stay as they are. This answers the limit
  above. It does not cancel the lost share: a board that was stolen, not broken, still holds one.
* **Renew all shares.** Every holder gets a new share of the same key, and the old shares stop
  working. This is what makes a stolen board's share useless, again with the same key and address.

Neither has been tried here, in code or on a board.

## Build and run

With xous-core (branch `dabao-burner`) checked out next to `ethereum-app`, and the Xous toolchain installed
(`cargo xtask install-toolkit` in xous-core):

```sh
./build.sh               # host and device binaries (or ./build.sh emu / ./build.sh device)

# emulator: only the base services (ticktimer, log, names), then the two processes
cd ../../xous-core
cargo xtask dabao-emu ../ethereum-app/dabao-app-eth-burner/target/release/eth-approver \
    ../ethereum-app/dabao-app-eth-burner/target/release/eth-burner
# in another terminal, from this directory
tools/eth_client.py get-version
tools/eth_client.py get-address "m/44'/60'/0'/0/0"
# each sign command waits for its approval: `touch target/eth-burner-approve` once it is sent
tools/eth_client.py sign-tx --expect <the address logged at boot>
tools/eth_client.py sign-typed-data mail --expect <address>    # EIP-712; also `group` or a JSON file
tools/eth_client.py sign-message 'Hello' --expect <address>    # EIP-191; also siwe or 0xHEX

# device image: the app paths must come before the flags
cargo xtask dabao ../ethereum-app/dabao-app-eth-burner/target/riscv32imac-unknown-xous-elf/release/eth-approver \
    ../ethereum-app/dabao-app-eth-burner/target/riscv32imac-unknown-xous-elf/release/eth-burner \
    --feature usb-bao1x/generic-hid
tools/eth_client.py --hid get-address    # needs `pip install hidapi`
```

`tools/eth_client.py` has no dependencies for TCP (minimal CBOR, RLP, Keccak-256 and secp256k1 recovery in
`tools/ethlib.py`, which also implements EIP-191 and EIP-712 hashing: the sign commands print the expected
hashes and recover the signer from the returned signature); `--hid` uses `hidapi` and opens
VID 0x1d50 / PID 0x6197. `ETH_BURNER_PORT` changes the emulator's TCP port (default 7600).

## Reproduce it from scratch

These are the steps the firmware on the test board was built with, on a clean Linux machine (a GitHub
Codespace, 4 cores; nothing is installed on the PC the board is plugged into).

Rust is pinned to 1.99.1. With 1.100.0 the last step fails with `Error: Os { code: 2, kind: NotFound }`:
Cargo changed where build scripts write their output, and this xous-core's `xtask` no longer finds the
`SVD_PATH` file that `utralib` leaves there.

```sh
# 1. the two repositories, side by side
git clone --branch dabao-keystore-single-client https://github.com/BlockIndia-LLC/xous-core.git   # devcon8-workshop (d1d4b9b) + 1 commit
git clone --branch touch-confirm    https://github.com/BlockIndia-LLC/ethereum-app.git

# 2. Rust, and the version tags the Xous build checks for
#    (1.99.1, not the latest: see the note below)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.99.1
. "$HOME/.cargo/env"
cd xous-core
git remote add upstream https://github.com/betrusted-io/xous-core.git
git fetch upstream --tags

# 3. the Xous target for Rust (downloaded from betrusted-io/rust releases)
cargo xtask install-toolkit

# 4. the signer, for the emulator and for the board
cd ../ethereum-app/dabao-app-eth-burner
./build.sh
cargo test --release

# 5. the board image: loader.uf2, xous.uf2 and apps.uf2 in
#    xous-core/target/riscv32imac-unknown-xous-elf/release/
cd ../../xous-core
R=../ethereum-app/dabao-app-eth-burner/target/riscv32imac-unknown-xous-elf/release
cargo xtask dabao $R/eth-approver $R/eth-burner --feature usb-bao1x/generic-hid --feature keystore/single-client
```

Without `--feature keystore/single-client` the image has the stock keystore, open to every process (see
"The keystore, sealed").

The images are signed with the public developer key. A bao1x that boots one erases its factory secrets
and counts itself, for good, as a developer device.

To load them, put the board in its bootloader (hold `PROG`, tap `RESET`, release `PROG`): it shows up as a
USB drive named `BAOCHIP`. Copy the three files onto it, then press `PROG` to start. With 0.3.0 or later
already running, the `reboot` command replaces the buttons.

These steps were replayed as written, on 2026-11-17, on a new Codespace with no Rust on it: they ran to
the end in under seven minutes, and the three files they produced were flashed to the test board, where
the signer answered as 0.5.0 with the same address and a sealed keystore. (The first replay is what found
the Rust version problem above.)

The replay does **not** give the same bytes. Rebuilding in the same directory on the same machine left
`loader.uf2` unchanged and changed `xous.uf2`, most likely through the build timestamp; the replay, in
another directory on another machine, gave different files for all three, probably because source paths
end up in the binaries. So this shows the steps work, not that the firmware on a board can be matched to
the source. For these images, xous-core's `--no-timestamp` flag and a [baobit](https://github.com/sbellem/baobit)
(Guix) build are the way to that, and have not been tried; the boot stages below them were matched, see
[docs/VERIFICATION.md](docs/VERIFICATION.md).

### Ready-made firmware

The three files of that replayed build (0.5.0, sealed keystore) are published as release
[signer-v0.5.0](https://github.com/BlockIndia-LLC/ethereum-app/releases/tag/signer-v0.5.0), with their SHA-256
fingerprints, for people who want to try the signer without building it. Load them as described above. The
warning above applies in full: they are developer-key images, and booting one makes the board a developer
device for good. The fingerprints show that a download is the published file, not that it matches the
source (see the previous paragraph); the browser page can check downloaded files against them.

### Browser page: Dabao Workbench

`tools/web` is a small page (`index.html`, `app.js`, `style.css`) that talks to the board over USB
(WebHID and Web Serial), in Chrome or Edge on a computer. Nothing is installed. It is published as
**Dabao Workbench**, a community project by BlocksIndia, not affiliated with Baochip or CrossBar.

**Try it: <https://dabao.blocksindia.com/>**. The bootloader check works on any Dabao as
it comes; the signing parts need a board running this signer. That copy is published from this folder by `.github/workflows/pages.yml` on every push that changes it; the
files are copied as they are, nothing is built.

* **Connect** shows the signer's version, the board's address and its Sepolia balance.
* **Sign a message** and **Send a test transaction** ask the board, show a "touch the pad" banner with a
  countdown, then recover the signer from the reply and compare it with the board's address. A transaction
  is only sent to the network by a separate Broadcast button.
* **Check the bootloader** restarts the board into its bootloader (`reboot`), reads the `audit` output over
  Web Serial and compares the two boot stages' SHA-512 with builds that were rebuilt from source
  ([docs/VERIFICATION.md](docs/VERIFICATION.md)), then starts the signer again. The list of known builds is
  in the page (`KNOWN_BUILDS`) and has one entry so far, `v0.10.0-61-g5397e1b48`; any other version is
  reported as not in the list. Someone using the page trusts that list, and the chip's own report.
* A live meter of the touch sensor (`probe-confirm`).

Browsers give WebHID only to pages served over https or from `localhost`, not to a file opened from disk.
To run your own copy, `pwsh -File tools/web/serve.ps1` serves the folder at `http://localhost:8765/` (this computer only), and
`python3 -m http.server 8765` in that folder does the same.

The page is fixed to the Sepolia test network. It shows what it asks the board to sign, but the board has
no screen: a compromised computer could ask for something else.

It is static: no server of its own, no accounts, nothing collected. What it depends on is in the folder:

* `vendor/ethers-6.13.4.min.js` (MIT) does the Ethereum encoding and the signature checks. It is the file
  from the npm package `ethers@6.13.4`, whose tarball matched the registry's sha512; its own sha256 is
  `562de2cfc9021c75453b04c75587d20311fb585a6fb4acce5d872d21036170c2`.
* A Content-Security-Policy allows scripts and styles from the page's own origin only, no inline script,
  and network connections to one host, the Sepolia node `ethereum-sepolia-rpc.publicnode.com`, which is
  asked for the balance, nonce and fees and given the transaction on Broadcast. That node sees the
  address; it can lie about a balance but not forge a signature.
* `dabao.selfTest()` in the browser console replays a request, a reply and a transaction captured from a
  real board; every value should be `true`.

Anyone can host a changed copy of this page. A copy can ask a board to sign something other than what it
shows, and the touch would approve it: only use a copy you trust, on a test network.

### Windows host tools

`tools/windows` holds PowerShell scripts that talk to the board with Windows' own HID support: no Python,
no driver, nothing to install (PowerShell 7).

| Script | What it does |
|---|---|
| `dabao-flash.ps1 -Dir <folder> [-AppsOnly]` | asks the signer to reboot, waits for `BAOCHIP`, copies the firmware, starts it and prints the running version |
| `dabao-sign-hello.ps1` | sends an EIP-191 request for `Hello`; touch `PB1` to approve |
| `dabao-touch-meter.ps1` | shows the touch sensor's reading twice a second (`probe-confirm`) |
| `dabao-hid-send.ps1 -Hex <type and message> [-Match <text>]` | sends one raw request and prints the reply; `-Match` picks one board when two are plugged in |
| `dabao-mpc.ps1 status\|keygen\|sign` | Seedless Remote MPC signer: carries the messages between two boards (and, with `-Cloud 1`, a software party in a codespace), then checks the signature |
| `bip340-verify.ps1` | checks a Schnorr (BIP-340) signature; used by `dabao-mpc.ps1` |

The Ethereum scripts don't check signatures: the signer of a reply was recovered with `tools/ethlib.py`.

## Hardware tests

The checks to run on a real board are in xous-core's
[apps-dabao/HARDWARE-TESTS.md](../../xous-core/apps-dabao/HARDWARE-TESTS.md). Run so far on one dabao
(stepping A0), from a Windows host through raw HID reports:

* 0.1.0: get-version, get-address, sign-message and an EIP-1559 sign-tx, each answered in 80 to 200 ms
  with the signer recovered; the address was the same after reflashing. One such transaction was
  broadcast on Sepolia:
  `0xdd4a2bfe3d43b7757218c0c065b9a6da3c3ac6c1536d0fe2f421af15e7835b84`.
* 0.3.0: sign-message is refused after 15 s without a touch and signed after a touch on `PB1`;
  `probe-confirm` and `reboot` work.
* 0.4.0, as two processes: get-version (front desk) and get-address (approver, same address as before);
  `probe-confirm` reads the pad; sign-message is refused after 15 s without a touch and signed after one; a request naming
  another address is refused at once (159 ms).
* 0.5.0: `status` on a stock image and on a `keystore/single-client` image, as in "The keystore, sealed".
  On the sealed image: get-address (same address, so the approver reads the seed), `probe-confirm`, and
  sign-message refused after 15 s without a touch and signed after one (from the browser page, which
  also showed the two `status` lines).

Not run on a board yet: sign-typed-data, a second board.

## Layout

| Path | Role |
|---|---|
| `src/main.rs` | `eth-burner`, the front desk: transport, and passing requests to the approver |
| `src/approver.rs`, `src/signer.rs` | `eth-approver`: seed creation and storage (keystore slots or a host file), request handling and signing |
| `src/ipc.rs` | the one message between the two processes |
| `src/lib.rs` | the modules shared by the two binaries |
| `src/confirm.rs` | approval of a signing request: touch pad (device) or a file (emulator) |
| `src/mpc.rs` | MPC (threshold) signing: one party's side of key creation and signing (unit tested) |
| `src/party.rs` | `mpc-party`, a software party for tests on a computer |
| `mpc-wasm/` | the same party built for the browser (WebAssembly) |
| `src/protocol.rs` | framing, custom CBOR, HID chunking (unit tested) |
| `src/transport.rs` | HID (device) and TCP (emulator) transports; answers get-version |
| `protocol.cddl` | protocol definition |
| `tools/eth_client.py`, `tools/ethlib.py` | host client and its Ethereum helpers |
| `tools/web/` | browser wallet page (WebHID) and a local server for it; `mpc.html` is the Seedless Remote MPC signer page |
| `tools/windows/*.ps1` | Windows host scripts: flash, sign, touch meter, raw requests |
| `docs/` | illustrations for this README |
