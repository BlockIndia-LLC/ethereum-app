import { Transaction, Signature, JsonRpcProvider, Wallet, verifyMessage, hashMessage, keccak256, concat, parseEther, formatEther, getAddress, hexlify, getBytes, toUtf8Bytes }
  from "./vendor/ethers-6.13.4.min.js";

// ---------------------------------------------------------------- constants
const VID = 0x1d50, PID = 0x6197, USAGE_PAGE = 0xff00;
const TYPE_ERC4527 = 0x01, TYPE_CUSTOM = 0x02;
const CHAIN_ID = 11155111n;                       // Sepolia, and nothing else
const RPC = "https://ethereum-sepolia-rpc.publicnode.com";
const EXPLORER = "https://sepolia.etherscan.io";
const PATH = [44, true, 60, true, 0, true, 0, false, 0, false];   // m/44'/60'/0'/0/0
const APPROVE_SECONDS = 15;
const ERRORS = { 1: "not approved", 2: "invalid request", 3: "unsupported", 4: "busy", 5: "internal error", 6: "not ready" };

// ---------------------------------------------------------------- CBOR (the subset the signer uses)
export class Tag { constructor(tag, value) { this.tag = tag; this.value = value; } }

function head(major, n) {
  if (n < 24) return [major << 5 | n];
  if (n < 0x100) return [major << 5 | 24, n];
  if (n < 0x10000) return [major << 5 | 25, n >> 8, n & 255];
  if (n < 0x100000000) return [major << 5 | 26, n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  throw new Error("integer too large for this encoder");
}

export function cborEncode(v) {
  if (typeof v === "boolean") return [v ? 0xf5 : 0xf4];
  if (typeof v === "number") return head(0, v);
  if (typeof v === "bigint") return head(0, Number(v));
  if (v instanceof Uint8Array) return [...head(2, v.length), ...v];
  if (typeof v === "string") { const b = toUtf8Bytes(v); return [...head(3, b.length), ...b]; }
  if (Array.isArray(v)) return [...head(4, v.length), ...v.flatMap(cborEncode)];
  if (v instanceof Map) return [...head(5, v.size), ...[...v].flatMap(([k, x]) => [...cborEncode(k), ...cborEncode(x)])];
  if (v instanceof Tag) return [...head(6, v.tag), ...cborEncode(v.value)];
  throw new Error("can't encode " + v);
}

export function cborDecode(b, i = 0) {
  const ib = b[i++], major = ib >> 5, ai = ib & 31;
  let n = ai;
  if (ai >= 24 && major !== 7) {
    const size = { 24: 1, 25: 2, 26: 4, 27: 8 }[ai];
    if (!size) throw new Error("unsupported CBOR");
    n = 0;
    for (let k = 0; k < size; k++) n = n * 256 + b[i++];
  }
  if (major === 0) return [n, i];
  if (major === 1) return [-1 - n, i];
  if (major === 2) return [b.slice(i, i + n), i + n];
  if (major === 3) return [new TextDecoder().decode(b.slice(i, i + n)), i + n];
  if (major === 4) { const out = []; for (let k = 0; k < n; k++) { let x; [x, i] = cborDecode(b, i); out.push(x); } return [out, i]; }
  if (major === 5) { const out = new Map(); for (let k = 0; k < n; k++) { let key, x; [key, i] = cborDecode(b, i); [x, i] = cborDecode(b, i); out.set(key, x); } return [out, i]; }
  if (major === 6) { let x; [x, i] = cborDecode(b, i); return [new Tag(n, x), i]; }
  if (ai === 20) return [false, i];
  if (ai === 21) return [true, i];
  if (ai === 22) return [null, i];
  throw new Error("unsupported CBOR");
}

const keypath = (path = PATH) => new Tag(304, new Map([[1, path]]));

export function customRequest(command, withPath = false) {
  const m = new Map([[1, command]]);
  if (withPath) m.set(2, keypath(withPath === true ? PATH : withPath));      // true: the Ethereum path
  return Uint8Array.from([TYPE_CUSTOM, ...cborEncode(m)]);
}

// ERC-4527 eth-sign-request. dataType: 3 = EIP-191 message, 4 = typed (EIP-1559) transaction.
export function signRequest(requestId, signData, dataType, chainId) {
  const m = new Map([[1, new Tag(37, requestId)], [2, signData], [3, dataType]]);
  if (chainId !== undefined) m.set(4, chainId);
  m.set(5, keypath());
  m.set(7, "dabao-web");
  return Uint8Array.from([TYPE_ERC4527, ...cborEncode(m)]);
}

// ---------------------------------------------------------------- the board, over WebHID
// Envelope: length (u32 BE) || type || message, cut into 64-byte reports.
class Board {
  constructor(device) {
    this.device = device; this.buf = []; this.waiter = null;
    device.addEventListener("inputreport", e => {
      this.buf.push(...new Uint8Array(e.data.buffer, e.data.byteOffset, e.data.byteLength));
      this.#deliver();
    });
  }
  #deliver() {
    if (!this.waiter || this.buf.length < 4) return;
    const n = ((this.buf[0] << 24) | (this.buf[1] << 16) | (this.buf[2] << 8) | this.buf[3]) >>> 0;
    if (this.buf.length < 4 + n) return;
    const body = Uint8Array.from(this.buf.slice(4, 4 + n));
    this.buf = [];
    const w = this.waiter; this.waiter = null; w(body);
  }
  async exchange(body, timeoutMs = 5000) {
    if (this.waiter) throw new Error("the board is still answering the previous request");
    this.buf = [];
    const frame = new Uint8Array(4 + body.length);
    new DataView(frame.buffer).setUint32(0, body.length);
    frame.set(body, 4);
    const reply = new Promise((resolve, reject) => {
      const t = setTimeout(() => { this.waiter = null; reject(new Error("the board did not answer in time")); }, timeoutMs);
      this.waiter = b => { clearTimeout(t); resolve(b); };
    });
    for (let off = 0; off < frame.length; off += 64) {
      const report = new Uint8Array(64);
      report.set(frame.subarray(off, off + 64));
      await this.device.sendReport(0, report);
    }
    return reply;
  }
  // Decoded reply: throws on an error-response.
  async ask(body, timeoutMs) {
    const r = await this.exchange(body, timeoutMs);
    const [m] = cborDecode(r, 1);
    if (r[0] === TYPE_CUSTOM && m.get(1) !== 0) {
      const e = new Error(`${ERRORS[m.get(1)] ?? "error " + m.get(1)}${m.get(6) ? ": " + m.get(6) : ""}`);
      e.code = m.get(1);
      throw e;
    }
    return { type: r[0], map: m };
  }
  // Ask for a signature and wait for the touch. Returns the 65 signature bytes.
  async sign(signData, dataType, chainId) {
    const requestId = crypto.getRandomValues(new Uint8Array(16));
    const { type, map } = await this.ask(signRequest(requestId, signData, dataType, chainId), (APPROVE_SECONDS + 6) * 1000);
    const echoed = map.get(1);
    if (type !== TYPE_ERC4527 || !(echoed instanceof Tag) || hexlify(echoed.value) !== hexlify(requestId)) {
      throw new Error("the reply doesn't belong to this request");
    }
    return map.get(2);
  }
}

// ---------------------------------------------------------------- bootloader check
// Boot stages that were rebuilt from the public source and compared with the official signed release.
// "code" is the SHA-512 of the stage without its signature block, "partition" that of the whole partition.
const VERIFICATION_RECORD = "https://github.com/BlockIndia-LLC/ethereum-app/blob/touch-confirm/dabao-app-eth-burner/docs/VERIFICATION.md";
export const KNOWN_BUILDS = [{
  version: "v0.10.0-61-g5397e1b48",
  baobit: "441559d7e1984623ec0a52f60f90240c740b6c41",
  boot0: {
    code: "563802e7f10fd0ca0a1c700c6313eff624aa57d9cd88d3c33af4b720eff5480432e01c116925a324a96e12d92953d7cb6076ea4557a22058e1a61be4c2b4dee2",
    partition: "a0680a73106600c4ece34f9393fc5c8eed4885e844b1b78b58fb3a8a299a885cd794c667a5e787083bce46bf7aff8d3f4affa6a93a38ba7b507bb0d47c70fa01",
  },
  boot1: {
    code: "e42b5aba61d98990ca24f5fc3b6cf012b14ea4d121f9bbe494baf4d9ae854d3ba88cdf26a288b88778826f816dc960c3ffe24b7c919108a3aca90f2dc4551a55",
    partition: "a12eb17f37c88e834bb7beef3f5163f232824e8044fcbab3bb37c6ac54d10f78d61ace96da9ebfc03e3cc9514312f22b18a9481747fc0526dc89733789db3927",
  },
  evidence: "rebuilt from source with baobit (GNU Guix) on 2026-11-17; equal to the official signed release v0.10.0",
}];

// The text printed by the bootloader's `audit` command, as fields.
export function parseAudit(text) {
  const line = re => (text.match(re) ?? [])[1]?.trim();
  const stage = n => ({
    code: line(new RegExp(`boot${n} code only:\\s*([0-9a-f]{128})`, "i")),
    partition: line(new RegExp(`boot${n} partition:\\s*([0-9a-f]{128})`, "i")),
    baobit: line(new RegExp(`boot${n} baobit toolchain:\\s*([0-9a-f]{40})`, "i")),
    key: line(new RegExp(`Boot${n}: key \\S+ \\(([^)]*)\\)`)),
  });
  const attacks = line(/Possible attack attempts:\s*(\d+)/);
  return {
    board: line(/Board type reads as:\s*(.+)/),
    version: line(/Semver is:\s*(\S+)/),
    stepping: line(/Stepping is:\s*(\S+)/),
    boot0: stage(0), boot1: stage(1),
    nextKey: line(/Next stage: key \S+ \(([^)]*)\)/),
    attacks: attacks === undefined ? undefined : Number(attacks),
    debugOff: /CM7 & debug confirmed fused off/.test(text),
    receiptsOk: /Boot1 receipts OK/.test(text),
    rollbackOk: /Boot1 anti-rollback OK/.test(text),
  };
}

// Compare an audit with the known builds. status: "ok", "bad" or "info".
export function checkAudit(a) {
  const rows = [];
  const add = (status, what, detail) => rows.push({ status, what, detail });
  const short = h => h ? `${h.slice(0, 16)}…${h.slice(-16)}` : "not reported";
  if (!a.boot0.code || !a.boot1.code) {
    return { verdict: "unreadable", rows: [{ status: "bad", what: "Audit output", detail: "The fingerprints could not be read from the bootloader's answer." }] };
  }
  const build = KNOWN_BUILDS.find(b => b.boot0.code === a.boot0.code || b.boot1.code === a.boot1.code || b.version === a.version);
  if (!build) {
    add("info", "Version", `${a.version ?? "unknown"} is not in this page's list of rebuilt versions.`);
    add("info", "boot0 code", short(a.boot0.code));
    add("info", "boot1 code", short(a.boot1.code));
    return { verdict: "unknown", rows };
  }
  let allMatch = true;
  for (const n of ["boot0", "boot1"]) {
    for (const part of ["code", "partition"]) {
      const good = a[n][part] === build[n][part];
      allMatch &&= good;
      add(good ? "ok" : "bad", `${n} ${part === "code" ? "code" : "whole partition"}`,
        good ? `${short(a[n][part])} equals the rebuilt image` : `${short(a[n][part])} differs from the rebuilt image ${short(build[n][part])}`);
    }
    if (a[n].baobit) add(a[n].baobit === build.baobit ? "ok" : "info", `${n} build recipe`, `baobit ${a[n].baobit.slice(0, 8)}`);
    if (a[n].key) add(a[n].key.trim() === "bao1" ? "ok" : "info", `${n} signed with`, `the "${a[n].key.trim()}" key`);
  }
  if (a.attacks !== undefined) add(a.attacks === 0 ? "ok" : "bad", "Attack attempts counted", String(a.attacks));
  add(a.debugOff ? "ok" : "info", "Debug access", a.debugOff ? "confirmed fused off" : "not confirmed off");
  if (a.nextKey) add("info", "Next stage (Xous) signed with", `the "${a.nextKey.trim()}" key${a.nextKey.trim() === "dev" ? ": a developer image, as this signer is" : ""}`);
  if (a.stepping) add("info", "Silicon", `stepping ${a.stepping}${a.stepping === "A0" ? " (pre-production)" : ""}`);
  return { verdict: allMatch ? "match" : "mismatch", build, rows };
}

// The bootloader's console, over Web Serial.
// A port the user already allowed is reused; otherwise the browser asks which one.
async function serialPort() {
  const allowed = (await navigator.serial.getPorts()).find(p => p.getInfo().usbVendorId === VID);
  return allowed ?? await navigator.serial.requestPort({ filters: [{ usbVendorId: VID }] });
}

// The bootloader has its own USB product id; a port with the applications' id belongs to running firmware.
async function withBootloader(fn) {
  const port = await serialPort();
  if (port.getInfo().usbProductId === PID) throw new Error("the board is running firmware, not its bootloader. Hold PROG, tap RESET, release PROG.");
  return withSerial(port, fn);
}

async function withSerial(port, fn) {
  await port.open({ baudRate: 115200 });
  try {
    await port.setSignals({ dataTerminalReady: true, requestToSend: true });
    const writer = port.writable.getWriter(), reader = port.readable.getReader();
    const decoder = new TextDecoder();
    let pending = null;                       // one read at a time: a read that lost a race is kept
    // Send a command; collect the answer until `until` shows up or the line goes quiet.
    const command = async (cmd, until, maxMs = 8000) => {
      await writer.write(new TextEncoder().encode(cmd + "\r"));
      let text = "", quiet = 0;
      const end = Date.now() + maxMs;
      while (Date.now() < end) {
        pending ??= reader.read();
        const chunk = await Promise.race([pending, new Promise(r => setTimeout(() => r(null), 400))]);
        if (chunk === null) { if (text && ++quiet >= 4) break; continue; }
        pending = null;
        if (chunk.done) break;
        quiet = 0; text += decoder.decode(chunk.value, { stream: true });
        if (until && until.test(text)) break;
      }
      return text;
    };
    try { return await fn(command); }
    finally { await reader.cancel().catch(() => {}); reader.releaseLock(); writer.releaseLock(); }
  } finally { await port.close().catch(() => {}); }
}

// ---------------------------------------------------------------- a simulated board
// For visitors without hardware. It answers like the signer does, with a throw-away key that lives
// only in this page. The "touch" is a click on pad PB1 in the drawing.
class SimBoard {
  constructor() { this.sim = true; this.wallet = Wallet.createRandom(); this.touch = null; this.pressed = false; }
  async ask(body) {
    const [m] = cborDecode(body, 1);
    const reply = (...pairs) => ({ type: TYPE_CUSTOM, map: new Map([[1, 0], ...pairs]) });
    switch (m.get(1)) {
      case 1: return reply([3, this.wallet.address]);
      case 2: return reply([5, "simulated"]);
      case 3: await new Promise(r => setTimeout(r, 150)); return reply([6, this.pressed ? "118 131" : "49 50"]);
      case 5: return reply([6, "simulated: there is no key store.\nThe key lives in this page and is thrown away when you leave."]);
      default: { const e = new Error("unsupported"); e.code = 3; throw e; }
    }
  }
  async sign(signData, dataType) {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => { this.touch = null; const e = new Error("not approved"); e.code = 1; reject(e); }, APPROVE_SECONDS * 1000);
      this.touch = () => { clearTimeout(t); resolve(); };
    });
    const digest = dataType === 3 ? hashMessage(signData) : keccak256(signData);
    const s = this.wallet.signingKey.sign(digest);
    return getBytes(concat([s.r, s.s, new Uint8Array([s.yParity])]));
  }
}

// ---------------------------------------------------------------- page
const $ = id => document.getElementById(id);
const log = s => { $("log").textContent += `[${new Date().toLocaleTimeString()}] ${s}\n`; $("log").scrollTop = 1e9; };
const provider = new JsonRpcProvider(RPC, Number(CHAIN_ID), { staticNetwork: true });
let board = null, address = null, signedTx = null, txReceipt = null, metering = false, meterLoop = null, haveLock = false;

function setOut(id, html) { $(id).innerHTML = html; }
const esc = s => String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const shorten = (s, n = 6) => s.length > 2 * n + 3 ? `${s.slice(0, n + 2)}…${s.slice(-n)}` : s;

// The state drives the status chip and the drawing: none, ready, sim, touch.
function setState(state, text, hint) {
  document.body.dataset.state = state;
  $("st").textContent = text;
  if (hint !== undefined) $("hint").textContent = hint;
}
function idleState() {
  if (board) return setState(board.sim ? "sim" : "ready", board.sim ? "Simulated board" : `Signer ${$("i-version").textContent}`, board.sim ? "Simulated board ready. Nothing here is really on a chip." : "Board ready.");
  setState("none", "No board", "Plug in a board, or try the simulated one.");
  sniff().catch(() => {});
}

// Without a signer: a serial port the visitor allowed earlier tells, by its product id alone and
// without opening it, whether the board sits in its bootloader or runs some other firmware.
async function sniff() {
  if (!("serial" in navigator)) return;
  const port = (await navigator.serial.getPorts()).find(p => p.getInfo().usbVendorId === VID);
  if (board || !port) return;
  if (port.getInfo().usbProductId === PID) setState("other", "Own firmware", "Your board is running its own firmware. The pin explorer and the bootloader check work with it.");
  else setState("boot", "In bootloader", "Your board is in its bootloader. Press PROG on it to start its firmware, or run the bootloader check.");
}

// Ask the board what it is. In the bootloader nothing is sent; running firmware is asked "ver",
// which our own firmware answers with a line like "KEY security key 0.1.1".
async function identify() {
  const out = $("identify-out");
  out.textContent = "Looking…";
  let port;
  try { port = await serialPort(); }
  catch (e) { out.textContent = "No board was picked. If that list was empty too, the board is not plugged in, or its cable only carries power."; return; }
  if (port.getInfo().usbProductId !== PID) {
    setState("boot", "In bootloader");
    out.textContent = "Your board is in its bootloader (a drive named BAOCHIP is showing). Press PROG on the board to start the firmware that is installed. From here you can also run the bootloader check.";
    log("identify: the board is in its bootloader");
    return;
  }
  let name = null;
  try {
    const text = await withSerial(port, command => command("ver\n", /\bdone\b/, 2500));
    name = (text.match(/^\s*[A-Z]+ (?!done\b)(\S.*?)\s*$/m) ?? [])[1] ?? null;
  } catch (e) { log(`identify: ${e.message}`); }
  setState("other", name ? name : "Own firmware");
  out.textContent = (name ? `Your board is running "${name}".` : "Your board is running firmware that did not give its name.") +
    " The pin explorer and the bootloader check work with it as it is. Only the signing cards stay off, because they speak to our signer firmware; the simulated board shows how they work.";
  log(`identify: ${name ?? "unnamed firmware"}`);
}

function enable(on) {
  for (const id of ["s-message", "s-tx", "s-meter"]) on ? $(id).removeAttribute("disabled") : $(id).setAttribute("disabled", "");
  $("info").hidden = !on; $("chip-addr").hidden = !on; $("i-balance").hidden = !on;
  $("b-to-boot").disabled = !on || !!board?.sim;
  document.body.classList.toggle("sim", !!board?.sim);
  idleState();
}

// The drawing: 16 pads a side, as on the board (pin 40 and pin 1 are next to the USB socket).
// What each pad can do, from the board's published pin table. "touch" marks the pads we measured
// working as touch sensors with the tour firmware.
const POWER = {
  GND: "Ground.", VBUS: "5 V straight from the USB socket.", VSYS: "The board's supply input.",
  "3V3": "The board's 3.3 V supply.", ON: "Enable (EN): switches the board's supply on and off.", RUN: "Reset (RST_N), the same line as the RESET button.",
};
export const PIN_FUNCTIONS = {
  PC13: ["BIO29", "QSPI1 CS1"], PC12: ["BIO28", "QSPI1 CS0", "SD CMD"], PC11: ["BIO27", "QSPI1 CLK", "SD CLK"],
  PC10: ["BIO26", "QSPI1 D3", "SD D3"], PC9: ["BIO25", "QSPI1 D2", "SD D2", "ADC0"], PC8: ["BIO24", "QSPI1 D1", "SD D1"],
  PC7: ["BIO23", "QSPI1 D0", "SD D0"], PC3: ["BIO19", "SPI2 CS0", "PWM2.3"], PC2: ["BIO18", "SPI2 D1", "PWM2.2"],
  PC1: ["BIO17", "SPI2 D0", "PWM2.1"], PC0: ["BIO16", "SPI2 CLK", "PWM2.0"], PB14: ["BIO14", "UART2 TX", "touch"],
  PB13: ["BIO13", "UART2 RX", "touch"], PB12: ["BIO12", "SPI2 CS1", "I2C0 SDA", "touch"], PB11: ["BIO11", "SPI2 CS0", "I2C0 SCL", "touch"],
  PB1: ["BIO1", "PWM1.1", "touch"], PB2: ["BIO2", "PWM1.2", "touch"], PB3: ["BIO3", "PWM1.3", "touch"],
  PB4: ["BIO4", "touch"], PB5: ["BIO5", "touch"],
};

// Plain-English lines for the pin panel.
const ROLES = { CS0: "chip select 0", CS1: "chip select 1", CLK: "clock", CMD: "command line", SDA: "data line", SCL: "clock line", TX: "transmit", RX: "receive" };
const role = f => { const r = f.split(" ")[1] ?? ""; return ROLES[r] ?? (/^D\d$/.test(r) ? `data line ${r[1]}` : r); };
const EXPLAIN = [
  [/^touch$/, () => ["Touch pad", "Senses a fingertip on the bare pad, with no extra parts. We measured this one with our tour firmware."]],
  [/^BIO/, f => [f, `Programmable input/output ${f.slice(3)}. The chip's small BIO processors can drive it with custom signals and exact timing.`]],
  [/^QSPI1/, f => [f, `Fast SPI port 1 (QSPI), ${role(f)}. Typically for flash memory chips.`]],
  [/^SPI2/, f => [f, `SPI port 2, ${role(f)}. Typically for displays and sensors.`]],
  [/^SD /, f => [f, `SD card interface, ${role(f)}.`]],
  [/^I2C/, f => [f, `I2C bus 0, ${role(f)}. Typically for sensors, small displays and secure elements; many devices share the two wires.`]],
  [/^UART/, f => [f, `Serial port 2, ${role(f)}. Typically for a text console or a module such as GPS.`]],
  [/^PWM/, f => [f, "Pulse-width output. Typically for dimming an LED or driving a buzzer or servo."]],
  [/^ADC/, f => [f, "Analog input. Measures a voltage instead of only on and off."]],
];
const FILTERS = [
  ["Touch", f => f === "touch"], ["SPI", f => /^SPI2/.test(f)], ["QSPI", f => /^QSPI1/.test(f)], ["SD card", f => /^SD /.test(f)],
  ["I2C", f => /^I2C/.test(f)], ["UART", f => /^UART/.test(f)], ["PWM", f => /^PWM/.test(f)], ["ADC", f => /^ADC/.test(f)],
  ["Power", (f, name) => name !== "GND" && !!POWER[name]], ["Ground", (f, name) => name === "GND"],
];
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const allPads = () => [...document.querySelectorAll(".pad")];

function clearFilter() {
  for (const p of allPads()) p.classList.remove("hl", "dim");
  for (const b of $("pin-filters").children) b.classList.remove("on");
}

function showPin(el) {
  const { name, pin } = el.dataset;
  clearFilter();
  document.querySelector(".pad.sel")?.classList.remove("sel");
  el.classList.add("sel");
  const box = $("pin-info"); box.textContent = "";
  const head = mk("p", "pin-head"); head.append(mk("span", "pin-name", name), mk("span", "note", `pin ${pin}`));
  box.append(head);
  if (POWER[name]) { box.append(mk("p", "pin-desc", POWER[name])); return; }
  if (name === "PB1") box.append(mk("p", "pin-desc pin-star", "The signer's approve pad: touch it to confirm a signature."));
  const list = mk("dl", "pin-list");
  const fns = PIN_FUNCTIONS[name];
  for (const f of [...fns.filter(x => x === "touch"), ...fns.filter(x => x !== "touch")]) {
    const [label, text] = EXPLAIN.find(([re]) => re.test(f))[1](f);
    list.append(mk("dt", f === "touch" ? "touchtag" : "", label), mk("dd", "", text));
  }
  box.append(list, mk("p", "note", "A pad does one of these jobs at a time; the firmware chooses which."));
}

function showFilter(label, test, button) {
  const wasOn = button.classList.contains("on");
  clearFilter();
  document.querySelector(".pad.sel")?.classList.remove("sel");
  const box = $("pin-info"); box.textContent = "";
  if (wasOn) { box.append(mk("p", "note", "Click a pad on the board, or pick a function above.")); return; }
  button.classList.add("on");
  const hits = [];
  for (const p of allPads()) {
    const fns = (PIN_FUNCTIONS[p.dataset.name] ?? [""]).filter(f => test(f, p.dataset.name));
    p.classList.toggle("hl", fns.length > 0); p.classList.toggle("dim", fns.length === 0);
    if (fns.length) hits.push([p, fns]);
  }
  box.append(mk("p", "pin-head", `${label}: ${hits.length} pad${hits.length === 1 ? "" : "s"}`));
  const list = mk("div", "hitlist");
  for (const [p, fns] of hits) {
    const b = mk("button", "quiet small hit", `${p.dataset.name} · pin ${p.dataset.pin}${fns[0] && fns[0] !== "touch" ? " · " + fns.join(", ") : ""}`);
    b.onclick = () => showPin(p);
    list.append(b);
  }
  box.append(list);
}

function drawPads() {
  const top = "VBUS VSYS GND ON 3V3 PB5 PB4 GND PB3 PB2 RUN PB1 GND PB11 PB12 GND".split(" ");
  const bottom = "PC13 PC12 GND PC11 PC10 PC9 PC8 GND PC7 PC3 PC2 PC1 GND PC0 PB14 PB13".split(" ");
  const svg = tag => document.createElementNS("http://www.w3.org/2000/svg", tag);
  const pad = (name, pin, i, y, labelY) => {
    const x = (36 + (1.37 + 2.54 * i) * 8).toFixed(1);
    const c = svg("circle");
    c.setAttribute("cx", x); c.setAttribute("cy", y); c.setAttribute("r", name === "PB1" ? 7 : 5.5);
    const kind = name === "GND" ? " gnd" : POWER[name] ? " pwr" : PIN_FUNCTIONS[name].includes("touch") ? " touch" : "";
    c.setAttribute("class", `pad${kind}${name === "PB1" ? " pb1" : ""}`);
    if (name === "PB1") c.id = "pad-pb1";
    c.dataset.name = name; c.dataset.pin = pin;
    c.setAttribute("tabindex", "0"); c.setAttribute("role", "button"); c.setAttribute("aria-label", `${name}, pin ${pin}`);
    const t = svg("title"); t.textContent = `${name} (pin ${pin})`; c.append(t);
    c.addEventListener("click", () => showPin(c));
    c.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); showPin(c); } });
    const label = svg("text");
    label.setAttribute("x", x); label.setAttribute("y", labelY); label.setAttribute("class", `silk mid padlabel${name === "GND" ? " faint" : ""}`);
    label.textContent = name;
    $("pads").append(c, label);
  };
  top.forEach((n, i) => pad(n, 40 - i, i, 36.9, 52));
  bottom.forEach((n, i) => pad(n, 1 + i, i, 179.1, 168.5));
  for (const [label, test] of FILTERS) {
    const b = mk("button", "chip linkish", label);
    b.onclick = () => showFilter(label, test, b);
    $("pin-filters").append(b);
  }
  const pb1 = $("pad-pb1");
  pb1.addEventListener("pointerdown", () => { if (board?.sim) { board.pressed = true; board.touch?.(); } });
  for (const ev of ["pointerup", "pointerleave"]) pb1.addEventListener(ev, () => { if (board?.sim) board.pressed = false; });
}

// A receipt: one card per signature, newest first. Values are set as text, never as HTML.
function addReceipt(title, good, rows) {
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
  const card = el("div", `receipt${good ? "" : " bad-r"}`);
  const head = el("div", "receipt-head");
  head.append(el("span", "title", title),
    el("span", good ? "ok" : "bad", good ? "✓ Verified against the board's address" : "✗ The signer is not this board"),
    el("span", "when", `${board?.sim ? "simulated · " : ""}${new Date().toLocaleTimeString()}`));
  const grid = el("div", "rows");
  for (const [k, v, mono] of rows) {
    const copy = el("button", "quiet small", "Copy");
    copy.onclick = () => navigator.clipboard.writeText(v).then(() => { copy.textContent = "Copied"; setTimeout(() => copy.textContent = "Copy", 1200); }).catch(() => {});
    const val = el("span", `v${mono ? " mono" : ""}`, v); val.title = v;
    grid.append(el("span", "k", k), val, mono ? copy : el("span"));
  }
  const stages = el("div", "stages");
  card.append(head, grid, stages);
  $("receipts").prepend(card);
  return {
    stage(name, cls = "done", link) {
      let s = [...stages.children].find(x => x.dataset.name === name);
      if (!s) { s = el("span", "stage"); s.dataset.name = name; stages.append(s); }
      s.className = `stage ${cls}`; s.textContent = name;
      if (link) { const a = el("a", "", "view"); a.href = link; a.target = "_blank"; a.rel = "noopener"; s.append(" · ", a); }
    },
  };
}

async function stopMeter() { metering = false; if (meterLoop) await meterLoop.catch(() => {}); }

async function withTouch(fn) {
  await stopMeter();
  const end = Date.now() + APPROVE_SECONDS * 1000;
  const where = board?.sim ? "Click pad PB1 in the drawing to approve" : "Touch pad PB1 on the board to approve";
  const tick = () => { const left = Math.max(0, Math.ceil((end - Date.now()) / 1000)); setState("touch", `Waiting for touch · ${left} s`, `${where} (${left} s)`); };
  tick();
  showTab("sign");
  $("board-card").scrollIntoView({ block: "nearest", behavior: "smooth" });
  const timer = setInterval(tick, 250);
  try { return await fn(); } finally { clearInterval(timer); idleState(); }
}

async function refreshBalance() {
  if (board?.sim) { $("i-balance").textContent = "simulated"; return; }
  try { $("i-balance").textContent = Number(formatEther(await provider.getBalance(address))).toFixed(4) + " Sepolia ETH"; }
  catch (e) { $("i-balance").textContent = "balance unavailable"; }
}

// Two tabs talking to one board mix up each other's messages, so only one tab of this page may hold it.
function claim() {
  if (haveLock || !navigator.locks) return Promise.resolve(true);
  return new Promise(resolve => navigator.locks.request("dabao-board", { ifAvailable: true }, lock => {
    if (!lock) { resolve(false); return; }
    haveLock = true; resolve(true);
    return new Promise(() => {});                 // held until this tab closes
  }));
}

async function connect() {
  const [device] = await navigator.hid.requestDevice({ filters: [{ vendorId: VID, productId: PID, usagePage: USAGE_PAGE }] });
  $("connect-help").hidden = !!device;
  if (device) await attach(device);
  else log("no signer was picked");
}

// A board the user already allowed is picked up again without a dialog: on load, on plug-in, after a restart.
async function reattach() {
  if (board) return;
  const device = (await navigator.hid.getDevices()).find(d => d.vendorId === VID && d.productId === PID);
  if (device) await attach(device);
}

async function attach(device) {
  if (device && !(await claim())) {
    setState("none", "In use in another tab", "This page is open in another tab that holds the board. Close one of them.");
    log("another tab of this page holds the board");
    return;
  }
  if (device && !device.opened) await device.open();
  board = device ? new Board(device) : new SimBoard();
  log(device ? `connected to "${device.productName}"` : "started a simulated board");
  try {
    const version = (await board.ask(customRequest(2))).map.get(5);
    const info = (await board.ask(customRequest(1, true))).map;
    address = getAddress(info.get(3));
    $("i-version").textContent = version;
    $("i-address").textContent = address;
    $("chip-addr").textContent = shorten(address, 4);
    $("i-explorer").innerHTML = `<a href="${EXPLORER}/address/${address}" target="_blank" rel="noopener">${EXPLORER.replace("https://", "")}/address/…</a>`;
    // Which of the signer's two processes can reach the keystore (0.5.0 and later).
    try { $("i-keystore").textContent = (await board.ask(customRequest(5))).map.get(6) ?? "–"; }
    catch (e) { $("i-keystore").textContent = "not reported by this signer version"; }
    $("t-to").value = address;
    log(`signer ${version}, address ${address}`);
  } catch (e) {
    board = null;
    setState("none", "Board not answering", "The board did not answer. Press RESET on it, then click Connect signer.");
    throw e;
  }
  enable(true);
  refreshBalance();
  if (device && !location.hash) showTab("sign", false);
}

function simulate() {
  if (board && !board.sim) { log("a real board is connected: unplug it to try the simulated one"); return; }
  board = null;
  return attach(null);
}

async function toBootloader() {
  await stopMeter();
  setOut("c-out", "Asking the signer to restart…");
  await board.ask(customRequest(4), 4000);
  log("the signer is restarting into the bootloader");
  setOut("c-out", "The board is restarting into its bootloader. Give it a few seconds, then click \"Read and check\".");
}

async function checkBoard() {
  setOut("c-out", "Reading the bootloader's audit…");
  let text;
  try {
    text = await withBootloader(command => command("audit", /anti-rollback/i));
  } catch (e) {
    setOut("c-out", `<span class="bad">Could not read the bootloader.</span> ${esc(e.message)}\nIs the board in its bootloader (a drive named BAOCHIP shows up)?`);
    log(`check failed: ${e.message}`);
    return;
  }
  const audit = parseAudit(text), result = checkAudit(audit);
  const mark = { ok: ["✓", "ok"], bad: ["✗", "bad"], info: ["·", "note"] };
  const verdicts = {
    match: `<span class="verdict ok">✓ The bootloader matches the published source.</span>\nBoth stages equal build ${esc(result.build?.version)}, ${esc(result.build?.evidence)}.`,
    mismatch: `<span class="verdict bad">✗ The bootloader does NOT match the rebuilt images.</span>\nDon't trust this board with a key until you know why.`,
    unknown: `<span class="verdict">This bootloader version isn't in this page's list.</span>\nThat is not a failure: nobody has recorded a rebuild of it here yet. The verification record explains how to rebuild and compare.`,
    unreadable: `<span class="verdict bad">The answer could not be understood.</span>`,
  };
  setOut("c-out", `${verdicts[result.verdict]}\n` +
    `<details><summary class="note">Show every check</summary><table class="check">${result.rows.map(r => `<tr><td class="${mark[r.status][1]}">${mark[r.status][0]}</td><td>${esc(r.what)}</td><td class="mono">${esc(r.detail)}</td></tr>`).join("")}</table></details>` +
    `<span class="note">What this can't show: the fingerprints are reported by the chip itself, so a dishonest factory step would not be caught. ` +
    `<a href="${VERIFICATION_RECORD}" target="_blank" rel="noopener">How the rebuild was done, and its limits</a>.</span>`);
  log(`bootloader check: ${result.verdict}${audit.version ? " (" + audit.version + ")" : ""}`);
  $("b-to-signer").disabled = false;
}

async function toSigner() {
  setOut("c-out", $("c-out").innerHTML + "\nStarting the signer…");
  try { await withBootloader(command => command("boot", null, 1500)); } catch (e) { log(`start signer: ${e.message}`); }
  $("b-to-signer").disabled = true;
  log("asked the bootloader to start the signer");
  for (let i = 0; i < 20 && !board; i++) { await new Promise(r => setTimeout(r, 1000)); await reattach().catch(() => {}); }
  log(board ? "the signer is back" : "the signer did not come back by itself: click Connect signer");
}

async function signMessage() {
  const text = $("m-text").value;
  setOut("m-out", "Waiting for the touch…");
  try {
    const sig = await withTouch(() => board.sign(toUtf8Bytes(text), 3));
    const signer = verifyMessage(text, hexlify(sig));
    const good = signer === address;
    setOut("m-out", "");
    addReceipt("Message signed", good, [["Message", text], ["Signed by", signer, true], ["Signature", hexlify(sig), true]]);
    log(`message signed; recovered signer ${signer}`);
  } catch (e) {
    setOut("m-out", `<span class="bad">Not signed.</span> ${esc(e.message)}`);
    log(`message not signed: ${e.message}`);
  }
}

async function signTx() {
  signedTx = null; txReceipt = null; $("b-broadcast").disabled = true;
  try {
    const to = getAddress($("t-to").value.trim());
    const value = parseEther($("t-amount").value.trim());
    setOut("t-out", "Reading the nonce and fees from Sepolia…");
    const [nonce, block] = await Promise.all([provider.getTransactionCount(address, "pending"), provider.getBlock("latest")]);
    const tip = 1_000_000_000n;                                   // 1 gwei
    const tx = Transaction.from({
      type: 2, chainId: CHAIN_ID, nonce, to, value, gasLimit: 21000n,
      maxPriorityFeePerGas: tip, maxFeePerGas: tip + 2n * (block.baseFeePerGas ?? 0n) + 1_000_000_000n,
    });
    setOut("t-out", `Asking the board to sign:\n  send ${esc(formatEther(value))} Sepolia ETH\n  to <span class="mono">${esc(to)}</span>\n  nonce ${nonce}, at most ${esc(formatEther(tx.maxFeePerGas * tx.gasLimit))} ETH in fees\nWaiting for the touch…`);
    const sig = await withTouch(() => board.sign(getBytes(tx.unsignedSerialized), 4, CHAIN_ID));
    tx.signature = Signature.from({ r: hexlify(sig.slice(0, 32)), s: hexlify(sig.slice(32, 64)), yParity: sig[64] });
    const good = tx.from === address;
    txReceipt = addReceipt(`Transaction signed: ${formatEther(value)} Sepolia ETH`, good,
      [["To", to, true], ["Signed by", tx.from, true], ["Hash", tx.hash, true], ["Raw transaction", tx.serialized, true]]);
    txReceipt.stage("Signed");
    if (good && board.sim) {
      txReceipt.stage("Not broadcast: simulated", "");
      setOut("t-out", "Signed by the simulated board. It is not sent anywhere: the key is a throw-away with no funds.");
    } else if (good) {
      signedTx = tx; $("b-broadcast").disabled = false;
      txReceipt.stage("Broadcast", ""); txReceipt.stage("Confirmed", "");
      setOut("t-out", "Signed. Nothing has been sent yet: broadcast it to put it on Sepolia.");
    } else setOut("t-out", `<span class="bad">Signed, but the signer is not this board!</span>`);
    log(`transaction signed; hash ${tx.hash}`);
  } catch (e) {
    setOut("t-out", `<span class="bad">Not signed.</span> ${esc(e.shortMessage ?? e.message)}`);
    log(`transaction not signed: ${e.message}`);
  }
}

async function broadcast() {
  if (!signedTx) return;
  $("b-broadcast").disabled = true;
  const receipt = txReceipt;
  try {
    const sent = await provider.broadcastTransaction(signedTx.serialized);
    receipt?.stage("Broadcast", "done", `${EXPLORER}/tx/${sent.hash}`);
    setOut("t-out", `<span class="ok">Broadcast.</span> <a href="${EXPLORER}/tx/${sent.hash}" target="_blank" rel="noopener">View it on Sepolia Etherscan</a> (it can take half a minute to appear).`);
    log(`broadcast ${sent.hash}`);
    signedTx = null;
    provider.waitForTransaction(sent.hash, 1, 180000).then(r => {
      receipt?.stage("Confirmed", r && r.status === 1 ? "done" : "fail");
      log(r ? `confirmed in block ${r.blockNumber}` : "not confirmed within three minutes");
      refreshBalance();
    }).catch(e => log(`waiting for confirmation: ${e.shortMessage ?? e.message}`));
  } catch (e) {
    receipt?.stage("Broadcast", "fail");
    setOut("t-out", `<span class="bad">Broadcast failed.</span> ${esc(e.shortMessage ?? e.message)}`);
    log(`broadcast failed: ${e.message}`);
    $("b-broadcast").disabled = false;
  }
}

function meter() {
  if (metering) { metering = false; return; }
  metering = true;
  $("b-meter").textContent = "Stop meter";
  meterLoop = (async () => {
    while (metering && board) {
      try {
        const text = (await board.ask(customRequest(3), 3000)).map.get(6) ?? "";
        const m = text.match(/(\d+) (\d+)\s*$/);
        if (!m) { $("meter-val").textContent = text; break; }
        const hi = Number(m[2]);
        $("meter-val").textContent = `${m[1]} … ${m[2]}${hi > 54 ? "  touch" : ""}`;
        document.querySelector("#meter > div").style.width = Math.min(100, Math.max(0, (hi - 45) / 1.6)) + "%";
      } catch (e) { log(`meter: ${e.message}`); break; }
    }
    metering = false; $("b-meter").textContent = "Start meter";
  })();
}

// The ready-made firmware of each project's release, by SHA-256.
const LOADER = "395fabaad8d83f76bf9c98c11da07a3bdff8529fc685265268560d61e6758fd7";
export const FIRMWARE_SETS = {
  signer: { label: "touch-to-confirm signer 0.5.0", files: {
    "loader.uf2": "860561c3bc44087abd05f74daa8281c7286e31034d338bc0365a87ddb8816c32",
    "xous.uf2": "99ac1b9bfc3014ec12c8e9b38af068d70dcf3a64893aa082bd08c4a4bc1ab936",
    "apps.uf2": "fdd80b198106f7e2a8120e2ac5740b5895ca9f1e1a1d206a3fe4e3b5d3959296" } },
  antelope: { label: "Antelope signer 0.6.0", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "4f358f7f4039dfe7e333679caa1af35482d3207b8b7db45c59b19df81e004b3b",
    "apps.uf2": "cfb3a56b8e90e2ceaa5d5e19257b5cdbb0aa2c8e3cbe0e0186f8d23f508c8d1f" } },
  seckey: { label: "security key 0.1.1", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "6d9207770d618fad0bf00d0f0f566685b6c69bd016b71cad4cbccb199c34feff",
    "apps.uf2": "46fec7fe67588894504e3fadaa53a585fe053411f31ab10db3a29694ff5eadf6" } },
  display: { label: "display signer 0.7.1", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "dd3ed902007d5a30aede44b98d3859873be050b13c3cf4208a9fd7413a2b929d",
    "apps.uf2": "747746880979939947e72c00399688a5a6b1f74e096ffc2d1c275a471b529f97" } },
  // No box on this page: its check is on mpc.html. Listed so its files are named when dropped here.
  sharedkey11: { label: "Seedless Remote MPC signer 0.11.0", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "c12f1c40035278db9902dc15e250f43623ac316f1d150889018da41176805cef",
    "apps.uf2": "7c14a65c531036781536bfcf13e4734c7365afeaea58de39fa9ef449a13ba79c" } },
  sharedkey: { label: "Seedless Remote MPC signer 0.10.0", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "a39587fb905dbcacf3a061698b9d668bf057f16cc5cec7d81f5c4fab8c5d4b2f",
    "apps.uf2": "ae6d6765665bd5eda54b4b33fee7834a20a682c7dae5964a6685a391cec021ac" } },
};

// The file check: one slot per file of a project. Files are dropped or chosen, fingerprinted in the
// browser, and land in their slot by content, whatever they are called. A file of another project,
// or an unknown one, is listed underneath and never fills a slot.
const sha256Hex = async blob => [...new Uint8Array(await crypto.subtle.digest("SHA-256", await blob.arrayBuffer()))].map(b => b.toString(16).padStart(2, "0")).join("");
const ORDER = ["loader.uf2", "xous.uf2", "apps.uf2"];

function fwDraw(box) {
  const set = FIRMWARE_SETS[box.dataset.set], slots = box.querySelector(".slots");
  slots.textContent = "";
  ORDER.forEach((name, i) => {
    const got = box.fw.slots[name];
    const slot = mk("div", `slot${got ? " ok" : ""}`);
    slot.append(mk("span", "slot-n", got ? "✓" : String(i + 1)), mk("b", "", name),
      mk("span", "slot-s", got ? `${got.file} · ${(got.size / 1024).toFixed(0)} KB` : "waiting"),
      mk("span", "slot-h mono", `${set.files[name].slice(0, 12)}…`));
    slot.title = `Published fingerprint (SHA-256): ${set.files[name]}`;
    slots.append(slot);
  });
  const done = ORDER.filter(n => box.fw.slots[n]).length;
  box.querySelector(".fwbar > div").style.width = `${done / 3 * 100}%`;
  box.classList.toggle("ready", done === 3);
  const msg = box.querySelector(".fwmsg");
  msg.textContent = box.fw.busy ? "Reading the files…"
    : done === 3 ? "All three files are the published ones. Copy them to the BAOCHIP drive in this order: loader, xous, apps."
    : done ? `${done} of 3 checked. Still needed: ${ORDER.filter(n => !box.fw.slots[n]).join(", ")}.`
    : "Waiting for the files.";
  const strays = box.querySelector(".strays");
  strays.textContent = "";
  for (const t of box.fw.strays) strays.append(mk("li", "bad", t));
  if (done || box.fw.strays.length) {
    const again = mk("button", "quiet small", "Start over");
    again.onclick = () => { box.fw = { slots: {}, strays: [], busy: false }; fwDraw(box); };
    msg.append(" ", again);
  }
}

export async function fwAdd(box, files) {
  const set = FIRMWARE_SETS[box.dataset.set];
  box.fw.busy = true; box.fw.strays = []; fwDraw(box);
  for (const f of files) {
    const hash = await sha256Hex(f);
    const here = ORDER.find(n => set.files[n] === hash);
    const other = Object.values(FIRMWARE_SETS).find(o => o !== set && Object.values(o.files).includes(hash));
    if (here) box.fw.slots[here] = { file: f.name, size: f.size };
    else box.fw.strays.push(other ? `✗ ${f.name} belongs to the ${other.label}, not to this project. Don't mix them.`
      : `✗ ${f.name} is not one of the published files (its fingerprint starts ${hash.slice(0, 12)}…). Don't install it.`);
  }
  box.fw.busy = false; fwDraw(box);
  log(`file check (${set.label}): ${ORDER.filter(n => box.fw.slots[n]).length} of 3 files in place, ${box.fw.strays.length} rejected`);
}

function fwInit(box) {
  box.fw = { slots: {}, strays: [], busy: false };
  const drop = box.querySelector(".drop"), input = box.querySelector("input");
  const take = files => fwAdd(box, [...files]).catch(e => log(`file check: ${e.message}`));
  input.onchange = () => { take(input.files); input.value = ""; };
  for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); });
  for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); });
  drop.addEventListener("drop", e => take(e.dataTransfer.files));
  fwDraw(box);
}

// ---------------------------------------------------------------- Antelope signer: read the key
const ANTELOPE_PATH = [44, true, 194, true, 0, true, 0, false, 0, false];   // m/44'/194'/0'/0/0
async function antelopeKey() {
  if (board?.sim) { setOut("ant-out", "The simulated board has no Antelope key. This needs a real board running signer 0.6.0."); return; }
  if (!board) {
    setOut("ant-out", "Looking for a signer…");
    await reattach();
    if (!board) await connect();
    if (!board) { setOut("ant-out", "No signer found. This needs a board running the Antelope signer firmware (0.6.0), described below."); return; }
  }
  await stopMeter();
  try {
    const key = (await board.ask(customRequest(6, ANTELOPE_PATH))).map.get(10);
    setOut("ant-out", `<span class="ok">The board's Antelope key</span>\n<span class="mono">${esc(key)}</span>\nPath m/44'/194'/0'/0/0. Set it as a key of a test account to sign for that account.`);
    log(`Antelope key ${key}`);
  } catch (e) {
    const old = e.code === 2 || e.code === 3;
    setOut("ant-out", old ? `This board runs signer ${esc($("i-version").textContent)}, which signs Ethereum only. The Antelope key needs signer 0.6.0, described below.`
      : `<span class="bad">Could not read the key.</span> ${esc(e.message)}`);
    log(`Antelope key: ${e.message}`);
  }
}

// ---------------------------------------------------------------- security key: a login, with this page as the website
// An ECDSA signature as a security key sends it (DER) to the 64 bytes WebCrypto wants.
export function derToRaw(der) {
  const d = new Uint8Array(der);
  if (d[0] !== 0x30) throw new Error("not a DER signature");
  let i = d[1] & 0x80 ? 2 + (d[1] & 0x7f) : 2;
  const int = () => {
    if (d[i] !== 0x02) throw new Error("not a DER signature");
    const len = d[i + 1]; let v = d.slice(i + 2, i + 2 + len); i += 2 + len;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    const out = new Uint8Array(32); out.set(v, 32 - v.length); return out;
  };
  const r = int(), sVal = int(), raw = new Uint8Array(64);
  raw.set(r); raw.set(sVal, 32);
  return raw;
}
// What a website does with a login: check the signature over the key's data and the hash of the browser's data.
export async function verifyAssertion(spki, authData, clientDataJSON, signatureDer) {
  const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataJSON));
  const signed = new Uint8Array(authData.byteLength + 32);
  signed.set(new Uint8Array(authData)); signed.set(hash, authData.byteLength);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(signatureDer), signed);
}
let skCredential = null;
const skWhy = e => e.name === "NotAllowedError" ? "Cancelled, or no key answered in time. Is the key plugged in, and did you touch it?" : e.message;
async function skRegister() {
  setOut("sk-out", "Waiting for the key: follow the browser's dialog, and touch the key when it asks…");
  try {
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { name: "Dabao Workbench" },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "workbench-test", displayName: "Workbench test" },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],          // ES256, the only kind U2F has
      authenticatorSelection: { authenticatorAttachment: "cross-platform", residentKey: "discouraged", userVerification: "discouraged" },
      attestation: "none", timeout: 60000,
    } });
    const spki = cred.response.getPublicKey?.();
    if (!spki) throw new Error("the browser did not give the key's public key");
    skCredential = { id: cred.rawId, spki };
    $("b-sk-login").disabled = false;
    setOut("sk-out", `<span class="ok">✓ Registered.</span> The key made a key pair for this page and gave the public half.\nNow click "2. Log in".`);
    log("security key: registered");
  } catch (e) { setOut("sk-out", `<span class="bad">Not registered.</span> ${esc(skWhy(e))}`); log(`security key: register: ${e.message}`); }
}
async function skLogin() {
  setOut("sk-out", "Waiting for the key: touch it when the browser asks…");
  try {
    const a = await navigator.credentials.get({ publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      allowCredentials: [{ type: "public-key", id: skCredential.id }],
      userVerification: "discouraged", timeout: 60000,
    } });
    const good = await verifyAssertion(skCredential.spki, a.response.authenticatorData, a.response.clientDataJSON, a.response.signature);
    const counter = new DataView(a.response.authenticatorData).getUint32(33);
    setOut("sk-out", good ? `<span class="ok">✓ Logged in.</span> The key signed this page's challenge, and the signature checks out against the key registered a moment ago.\nThe key's login counter reads ${counter}.`
      : `<span class="bad">✗ The key answered, but its signature does not check out.</span>`);
    log(`security key: login ${good ? "verified" : "NOT verified"}, counter ${counter}`);
  } catch (e) { setOut("sk-out", `<span class="bad">Not logged in.</span> ${esc(skWhy(e))}`); log(`security key: login: ${e.message}`); }
}

function guard(fn) {
  return async () => { try { await fn(); } catch (e) { log(`error: ${e.message}`); } };
}

function theme(set) {
  let t = set;
  try { t ??= localStorage.getItem("theme"); if (set) localStorage.setItem("theme", set); } catch (e) { /* private window */ }
  t = t === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = t;
  $("b-theme").textContent = t === "light" ? "Dark" : "Light";
}

// Tabs. The one drawing of the board moves to whichever of Explore and Sign is showing.
// A link to a tab (#sign) or to something inside one (#s-check) opens the right tab.
const TABS = ["explore", "verify", "sign", "firmware", "antelope", "seckey", "display", "case", "projects"];
const UNDER = { sign: "projects", firmware: "projects", antelope: "projects", seckey: "projects", display: "projects" };      // screens that belong to the Projects tab
function showTab(name, remember = true) {
  for (const t of TABS) $(t).hidden = t !== name;
  const nav = UNDER[name] ?? name;
  for (const b of $("tabs").children) { const on = b.dataset.tab === nav; b.classList.toggle("on", on); b.setAttribute("aria-selected", on); }
  if ($(`slot-${name}`)) $(`slot-${name}`).append($("board-card"));
  if (remember) history.replaceState(null, "", `#${name}`);
}
function route() {
  const id = location.hash.slice(1);
  // A screen opens at its top: the browser would otherwise keep the scroll position of the screen before.
  if (TABS.includes(id)) { showTab(id, false); window.scrollTo({ top: 0, behavior: "instant" }); return; }
  const target = id ? $(id) : null, panel = target?.closest(".panel");
  if (panel) { showTab(panel.id, false); target.scrollIntoView(); }
  else if (!target) showTab("explore", false);
}

// The "back to projects" strip sticks just under the header, whose height changes when its chips wrap.
const header = document.querySelector("header.bar");
const setBarHeight = () => document.documentElement.style.setProperty("--bar-h", `${header.offsetHeight}px`);
new ResizeObserver(setBarHeight).observe(header);
setBarHeight();

drawPads();
for (const b of $("tabs").children) b.onclick = () => { showTab(b.dataset.tab); window.scrollTo({ top: 0, behavior: "instant" }); };
window.addEventListener("hashchange", route);
route();
theme();
$("b-theme").onclick = () => theme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
$("chip-addr").onclick = () => navigator.clipboard.writeText(address).then(() => {
  $("chip-addr").textContent = "Copied"; setTimeout(() => $("chip-addr").textContent = shorten(address, 4), 1200);
}).catch(() => {});
for (const box of document.querySelectorAll(".fwbox")) fwInit(box);
$("b-ant-key").onclick = guard(antelopeKey);
if (window.PublicKeyCredential) { $("b-sk-register").onclick = guard(skRegister); $("b-sk-login").onclick = guard(skLogin); }
else { $("sk-support").hidden = false; $("b-sk-register").disabled = true; }
$("b-sim").onclick = guard(simulate);
$("b-sim2").onclick = guard(async () => { showTab("sign"); window.scrollTo(0, 0); await simulate(); });
$("b-sign-msg").onclick = guard(signMessage);
$("b-sign-tx").onclick = guard(signTx);
$("b-broadcast").onclick = guard(broadcast);
$("b-meter").onclick = guard(meter);

if (!("hid" in navigator)) {
  $("support").hidden = false; $("b-connect").disabled = true;
} else {
  $("b-connect").onclick = guard(connect);
  $("b-to-boot").onclick = guard(toBootloader);
  navigator.hid.addEventListener("connect", () => reattach().catch(() => {}));
  navigator.hid.addEventListener("disconnect", e => {
    if (board && e.device === board.device) { board = null; metering = false; enable(false); log("the board was disconnected"); }
  });
  reattach().catch(e => log(`reconnect: ${e.message}`)).then(() => { if (!board) sniff().catch(() => {}); });
}
if ("serial" in navigator) {
  $("b-identify").onclick = guard(identify);
  for (const ev of ["connect", "disconnect"]) navigator.serial.addEventListener(ev, () => { if (!board) idleState(); });
  $("b-check").onclick = guard(checkBoard);
  $("b-to-signer").onclick = guard(toSigner);
} else {
  $("serial-support").hidden = false; $("b-check").disabled = true; $("b-identify").disabled = true;
}

// Known-answer checks, with a request, a reply and a transaction captured from a real board.
// Nothing is sent anywhere. Run `dabao.selfTest()` in the console: every value should be true.
export function selfTest() {
  const hex = u => [...u].map(b => b.toString(16).padStart(2, "0")).join("");
  const un = h => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)));
  const A = "0xb684148F96CE2FC06db8674403aB65FE33452d95";
  const out = {};
  out.getVersion = hex(customRequest(2)) === "02a10102";
  out.getAddress = hex(customRequest(1, true)) === "02a2010102d90130a1018a182cf5183cf500f500f400f4";
  const [v] = cborDecode(un("02a201000565302e312e30"), 1);
  out.decodeVersion = v.get(1) === 0 && v.get(5) === "0.1.0";
  const tx = Transaction.from({ type: 2, chainId: CHAIN_ID, nonce: 0, to: A, value: 10n ** 14n, gasLimit: 21000n,
    maxPriorityFeePerGas: 10n ** 9n, maxFeePerGas: 2n * 10n ** 9n });
  out.unsignedTx = tx.unsignedSerialized === "0x02f083aa36a780843b9aca00847735940082520894b684148f96ce2fc06db8674403ab65fe33452d95865af3107a400080c0";
  const [reply] = cborDecode(un("01a201d825509549ed7df1969010b6f902523f9798e702584112d1ac4de159e6206ffd9f7327c4bd3c894e9a7758b4f0088b53324a39473aa80c4f1a754d13c0de726aabe86bf2e5d420a619b8329c621e35f84e2a023b26f501"), 1);
  const sig = reply.get(2);
  tx.signature = Signature.from({ r: hexlify(sig.slice(0, 32)), s: hexlify(sig.slice(32, 64)), yParity: sig[64] });
  out.txSigner = tx.from === A;
  out.txHash = tx.hash === "0xdd4a2bfe3d43b7757218c0c065b9a6da3c3ac6c1536d0fe2f421af15e7835b84";
  out.messageSigner = verifyMessage("Hello", "0x28a71fa470568138dcde29d76cad16f822d9ef7771037c4dc138437602293cc52eb1b196a4c571821b66a4d7eb5e37c59fd1f5e6f3b28b2f2c388601e01eaad71c") === A;
  out.all = Object.values(out).every(Boolean);
  return out;
}
// For tests in the console: the encoders are pure functions.
window.dabao = { PIN_FUNCTIONS, FIRMWARE_SETS, fwAdd, derToRaw, verifyAssertion, cborEncode, cborDecode, customRequest, signRequest, Tag, hexlify, parseAudit, checkAudit, KNOWN_BUILDS, selfTest };
