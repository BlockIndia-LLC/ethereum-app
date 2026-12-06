// Seedless MPC signer: one key shared between Dabao boards and this browser (FROST, secp256k1, BIP-340; 2-of-2 or 2-of-3).
//
// This page does two jobs:
//  * it carries the messages between the parties. Nothing it carries lets it sign or learn the key:
//    the one secret message of key setup travels encrypted from party to party;
//  * it is a party itself: mpc.wasm is the board's own signing code, built for the browser.
// Nothing leaves this computer: the page makes no network request except loading its own files.

import { hex, unhex, utf8, bip340Verify } from "./secp.js";
import { taprootOutputKey, p2trAddress, p2trScript, noteScript, serialize, txid, vsize, taprootSighash } from "./btc.js";

// ---------------------------------------------------------------- constants
const VID = 0x1d50, PID = 0x6197, USAGE_PAGE = 0xff00, TYPE_CUSTOM = 0x02;
const CMD = { VERSION: 2, STATUS: 16, K1: 17, K2: 18, K3: 19, S1: 20, S2: 21, PACKAGE: 22, COMBINE: 23 };
const ERRORS = { 1: "not approved", 2: "invalid request", 3: "unsupported", 4: "busy", 5: "internal error", 6: "not ready" };
const TOUCH_MS = 21000;                         // the board waits 15 s for a touch
const SHARE_KEY = "dabao-mpc-share-v2";         // where this browser keeps its share

// "party number, then bytes": how parts are labelled in requests and replies
const tag = (id, body) => Uint8Array.from([id, ...body]);

// ---------------------------------------------------------------- CBOR (the subset the signer uses)
function head(major, n) {
  if (n < 24) return [major << 5 | n];
  if (n < 0x100) return [major << 5 | 24, n];
  if (n < 0x10000) return [major << 5 | 25, n >> 8, n & 255];
  throw new Error("too large for this encoder");
}

export function cborEncode(v) {
  if (typeof v === "number") return head(0, v);
  if (v instanceof Uint8Array) return [...head(2, v.length), ...v];
  if (Array.isArray(v)) return [...head(4, v.length), ...v.flatMap(cborEncode)];
  if (v instanceof Map) return [...head(5, v.size), ...[...v].flatMap(([k, x]) => [...cborEncode(k), ...cborEncode(x)])];
  throw new Error("can't encode " + v);
}

export function cborDecode(b, i = 0) {
  const ib = b[i++], major = ib >> 5, ai = ib & 31;
  let n = ai;
  if (ai >= 24) {
    const size = { 24: 1, 25: 2, 26: 4 }[ai];
    if (!size) throw new Error("unsupported CBOR");
    n = 0;
    for (let k = 0; k < size; k++) n = n * 256 + b[i++];
  }
  if (major === 0) return [n, i];
  if (major === 2) return [b.slice(i, i + n), i + n];
  if (major === 3) return [new TextDecoder().decode(b.slice(i, i + n)), i + n];
  if (major === 4) { const out = []; for (let k = 0; k < n; k++) { let x; [x, i] = cborDecode(b, i); out.push(x); } return [out, i]; }
  if (major === 5) { const out = new Map(); for (let k = 0; k < n; k++) { let key, x; [key, i] = cborDecode(b, i); [x, i] = cborDecode(b, i); out.set(key, x); } return [out, i]; }
  throw new Error("unsupported CBOR");
}

// The custom-CBOR request {1: command, 2: party number or bytes, 3: [bytes], 4: number of parties,
// 5: 1 to sign for the key's Taproot output key}.
function request(command, { id, data, parts, total, taproot } = {}) {
  const m = new Map([[1, command]]);
  if (id !== undefined) m.set(2, id); else if (data) m.set(2, data);
  if (parts) m.set(3, parts);
  if (total) m.set(4, total);
  if (taproot) m.set(5, 1);
  return Uint8Array.from(cborEncode(m));
}

// A decoded reply; throws on an error-response.
function answer(bytes, who) {
  const [m] = cborDecode(bytes, 0);
  if (m.get(1) !== 0) {
    const e = new Error(`${who}: ${ERRORS[m.get(1)] ?? "error " + m.get(1)}${m.get(6) ? " (" + m.get(6) + ")" : ""}`);
    e.code = m.get(1);
    throw e;
  }
  return m;
}

// ---------------------------------------------------------------- a party that is a board, over WebHID
// Envelope: length (u32 BE) || type || message, cut into 64-byte reports.
class BoardParty {
  kind = "board"; share = 0; of = 0; key = null; check = ""; version = "";
  constructor(device, name) {
    this.device = device; this.name = name; this.buf = []; this.waiter = null;
    this.where = "sealed inside the board's chip";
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
  async ask(message, timeoutMs = 5000) {
    if (this.waiter) throw new Error(`${this.name} is still answering the previous request`);
    this.buf = [];
    const frame = new Uint8Array(5 + message.length);
    new DataView(frame.buffer).setUint32(0, message.length + 1);
    frame[4] = TYPE_CUSTOM;
    frame.set(message, 5);
    const reply = new Promise((resolve, reject) => {
      const t = setTimeout(() => { this.waiter = null; reject(new Error(`${this.name} did not answer in time`)); }, timeoutMs);
      this.waiter = b => { clearTimeout(t); resolve(b); };
    });
    for (let off = 0; off < frame.length; off += 64) {
      const report = new Uint8Array(64);
      report.set(frame.subarray(off, off + 64));
      await this.device.sendReport(0, report);
    }
    const r = await reply;
    if (r[0] !== TYPE_CUSTOM) throw new Error(`${this.name} sent an unexpected reply`);
    return answer(r.subarray(1), this.name);
  }
  approve() {}                                  // a board asks its owner itself: a touch
}

// ---------------------------------------------------------------- a party that is this page (mpc.wasm)
// 32-byte slots, like the board's keystore slots; kept in localStorage if `key` is given.
class Store {
  constructor(key) {
    this.key = key; this.slots = new Map();
    if (!key) return;
    try {
      for (const [i, h] of Object.entries(JSON.parse(localStorage.getItem(key) ?? "{}"))) this.slots.set(Number(i), unhex(h));
    } catch (e) { this.slots.clear(); }
  }
  read(i) { return this.slots.get(i) ?? new Uint8Array(32); }
  write(i, bytes) {
    this.slots.set(i, bytes);
    if (!this.key) return true;
    try {
      localStorage.setItem(this.key, JSON.stringify(Object.fromEntries([...this.slots].map(([k, b]) => [k, hex(b)]))));
      return true;
    } catch (e) { return false; }
  }
}

let wasmModule = null;
async function loadWasm() {
  if (!wasmModule) {
    const bytes = await (await fetch("mpc.wasm")).arrayBuffer();
    log(`loaded mpc.wasm, SHA-256 ${hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)))}`);
    wasmModule = await WebAssembly.compile(bytes);
  }
  return wasmModule;
}

class PageParty {
  kind = "page"; share = 0; of = 0; key = null; check = ""; version = ""; approved = false;
  static async create(name, storeKey) {
    const p = new PageParty();
    p.name = name; p.store = new Store(storeKey);
    p.where = storeKey ? "in this browser's storage for this site (not sealed)" : "in this page's memory, until it is closed";
    const mem = () => new Uint8Array(p.wasm.memory.buffer);
    const env = {
      host_random: (ptr, len) => { crypto.getRandomValues(mem().subarray(ptr, ptr + len)); },
      host_slot_read: (i, ptr) => { mem().set(p.store.read(i), ptr); return 1; },
      host_slot_write: (i, ptr) => (p.store.write(i, mem().slice(ptr, ptr + 32)) ? 1 : 0),
      // an approval is used once
      host_confirm: () => { const ok = p.approved; p.approved = false; return ok ? 1 : 0; },
    };
    p.wasm = (await WebAssembly.instantiate(await loadWasm(), { env })).exports;
    return p;
  }
  async ask(message) {
    const w = this.wasm, ptr = w.alloc(message.length);
    new Uint8Array(w.memory.buffer).set(message, ptr);
    const len = w.handle(ptr, message.length);
    w.dealloc(ptr, message.length);
    const reply = new Uint8Array(w.memory.buffer).slice(w.reply_ptr(), w.reply_ptr() + len);
    return answer(reply, this.name);
  }
  approve() { this.approved = true; }           // called only from a click of the person at the page
}

// ---------------------------------------------------------------- the protocol, as the carrier sees it
async function readStatus(p) {
  const m = await p.ask(request(CMD.STATUS));
  const found = /holds share (\d) of (\d), setup check (\w+)/.exec(m.get(6) ?? "");
  p.share = found ? Number(found[1]) : 0;
  p.of = found ? Number(found[2]) : 0;
  p.check = found ? found[3] : "";
  p.key = found ? m.get(8) : null;
  p.version = (await p.ask(request(CMD.VERSION))).get(5) ?? "";
}

// A new key between `list` (2 or 3 parties); any two will sign. `turn(party, what)` runs just before a
// party needs its owner (a touch on a board, the click already given for this page).
export async function keygen(list, turn = () => {}) {
  const n = list.length;
  if (n < 2 || n > 3) throw new Error("a key is split between 2 or 3 parties");
  const others = i => list.map((_, j) => j).filter(j => j !== i);
  const published = [], sealed = [];
  for (let i = 0; i < n; i++) published.push((await list[i].ask(request(CMD.K1, { id: i + 1, total: n }))).get(8));
  for (let i = 0; i < n; i++) {
    const parts = others(i).map(j => tag(j + 1, published[j]));
    sealed.push((await list[i].ask(request(CMD.K2, { parts }))).get(9));
  }
  const keys = [], checks = [];
  for (let i = 0; i < n; i++) {
    // each other party's sealed message for this one; this page can't open them
    const parts = others(i).map(j => tag(j + 1, sealed[j].find(p => p[0] === i + 1).subarray(1)));
    await turn(list[i], "store its share of the new key");
    const m = await list[i].ask(request(CMD.K3, { parts }), TOUCH_MS);
    keys.push(hex(m.get(8))); checks.push(m.get(6));
  }
  await turn(null);
  if (new Set(keys).size !== 1) throw new Error("the parties disagree about the shared key");
  if (new Set(checks).size !== 1) throw new Error(`the parties saw different setups (${checks.join(" / ")}). Do not use this key.`);
  return { key: keys[0], check: checks[0] };
}

// One signature by two parties that hold shares of the same key: for the key itself, or with
// `taproot` for its Taproot output key (what a Bitcoin address of this key checks against).
export async function sign(a, b, message, turn = () => {}, taproot = false) {
  const pair = [a, b], commitments = [], shares = [];
  for (const p of pair) {
    await turn(p, "approve signing");
    commitments.push(tag(p.share, (await p.ask(request(CMD.S1, { data: message }), TOUCH_MS)).get(8)));
  }
  await turn(null);
  const pkg = (await a.ask(request(CMD.PACKAGE, { data: message, parts: commitments }))).get(8);
  for (const p of pair) shares.push(tag(p.share, (await p.ask(request(CMD.S2, { data: pkg, taproot }))).get(8)));
  return (await b.ask(request(CMD.COMBINE, { data: pkg, parts: shares, taproot }))).get(8);
}

// ---------------------------------------------------------------- the three-party demo (no boards)
export async function demo(say = () => {}) {
  const parties = [];
  for (const name of ["Party 1", "Party 2", "Party 3"]) parties.push(await PageParty.create(name, null));
  const yes = p => { p?.approve(); };
  const { key, check } = await keygen(parties, yes);
  say(`Key created. Public key ${key}; all three parties report the same ${check}.`);
  for (const p of parties) await readStatus(p);
  const message = utf8("any two will do");
  const results = [];
  for (const [i, j] of [[0, 1], [0, 2], [1, 2]]) {
    const signature = await sign(parties[i], parties[j], message, yes);
    const ok = await bip340Verify(unhex(key).subarray(1), message, signature);
    const changed = await bip340Verify(unhex(key).subarray(1), utf8("any two will do!"), signature);
    results.push(ok && !changed);
    say(`${parties[i].name} + ${parties[j].name}: signature ${hex(signature).slice(0, 24)}… ${ok ? "valid" : "NOT VALID"}; for a changed message: ${changed ? "ACCEPTED (wrong)" : "rejected"}.`);
  }
  const q = await taprootOutputKey(unhex(key).subarray(1));
  const forAddress = await sign(parties[0], parties[2], message, yes, true);
  const taprootOk = await bip340Verify(q, message, forAddress) && !(await bip340Verify(unhex(key).subarray(1), message, forAddress));
  results.push(taprootOk);
  say(`Bitcoin address of this key: ${p2trAddress(q)}. A signature for it: ${taprootOk ? "valid" : "NOT VALID"}.`);
  // one party alone, and a party that was not asked
  let alone = "refused";
  try {
    const c = tag(1, (await (yes(parties[0]), parties[0].ask(request(CMD.S1, { data: message })))).get(8));
    await parties[0].ask(request(CMD.PACKAGE, { data: message, parts: [c] }));
    alone = "ACCEPTED (wrong)";
  } catch (e) { /* expected */ }
  say(`One share alone: ${alone}.`);
  let unasked = "refused";
  try { await parties[1].ask(request(CMD.S1, { data: message })); unasked = "SIGNED (wrong)"; } catch (e) { /* expected */ }
  say(`A party nobody approved: ${unasked}.`);
  const pass = results.every(Boolean) && alone === "refused" && unasked === "refused";
  say(pass ? "All checks passed." : "A CHECK FAILED.");
  return { pass, key, check, shares: parties.map(p => `${p.share} of ${p.of}`) };
}

// ---------------------------------------------------------------- the page
const $ = id => document.getElementById(id);
const boards = [];
let page = null, busy = false, haveLock = false;
const everyone = () => [...boards, ...(page ? [page] : [])];

function log(text) {
  const box = $("log");
  if (!box) return;
  box.textContent += `${new Date().toLocaleTimeString()}  ${text}\n`;
  box.scrollTop = box.scrollHeight;
}

function el(name, cls, text) {
  const e = document.createElement(name);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function out(id, text, cls) {
  const box = $(id);
  box.textContent = "";
  if (text) box.append(el("span", cls, text));
}

function setState(state, text) { document.body.dataset.state = state; $("st").textContent = text; }

// Shown while a board waits for its owner.
function turn(p, what) {
  const box = $("prompt");
  if (p && p.kind === "board") {
    box.textContent = `Touch ${p.name} now (${what})`;
    box.hidden = false;
    setState("touch", `Touch ${p.name}`);
  } else {
    box.hidden = true;
    if (p) p.approve();                         // this page: the click that started this is the approval
  }
}

function render() {
  const list = everyone();
  const box = $("parties");
  box.textContent = "";
  for (const p of list) {
    const card = el("div", "party" + (p.share ? " has" : ""));
    card.append(el("h3", "", p.name), el("p", "where", `Share kept ${p.where}`));
    const dl = el("dl");
    const row = (k, v, mono) => dl.append(el("dt", "", k), el("dd", mono ? "mono" : "", v));
    row("Software", p.version || "–");
    row("Holds", p.share ? `share ${p.share} of ${p.of}` : "no share");
    if (p.key) { row("Shared key", hex(p.key), true); row("Setup check", p.check, true); }
    card.append(dl);
    box.append(card);
  }
  const holders = list.filter(p => p.share);
  const same = holders.length > 1 && holders.every(p => hex(p.key) === hex(holders[0].key) && p.check === holders[0].check);
  const agree = $("agree");
  agree.className = holders.length > 1 ? (same ? "good" : "bad") : "note";
  agree.textContent = holders.length < 2 ? "" : same
    ? `These ${holders.length} parties hold shares of one key and saw the same setup.`
    : "These parties do not hold shares of the same key, or saw different setups. Create a new key before using it.";

  const signers = $("signers");
  const kept = new Set([...signers.querySelectorAll("input:checked")].map(i => i.value));
  signers.textContent = "";
  holders.forEach((p, k) => {
    const label = el("label");
    const input = el("input");
    input.type = "checkbox"; input.value = p.name;
    input.checked = kept.size ? kept.has(p.name) : k < 2;
    label.append(input, ` ${p.name} (share ${p.share})`);
    signers.append(label);
  });
  if (!holders.length) signers.append(el("span", "note", "Nobody holds a share yet: create a key first."));

  $("b-keygen").textContent = list.length < 2 ? "Add a board first: a key needs 2 or 3 parties" : `Create a new shared key between these ${list.length} parties`;
  $("b-keygen").disabled = busy || list.length < 2 || list.length > 3;
  $("b-sign").disabled = busy || holders.length < 2;
  $("b-add").disabled = busy || !navigator.hid;
  $("b-refresh").disabled = busy;
  $("b-demo").disabled = busy;
  renderBitcoin().catch(e => log(`bitcoin: ${e.message}`));
  if (!busy) setState(boards.length ? "ready" : "none", boards.length ? `${boards.length} board${boards.length > 1 ? "s" : ""} + this browser` : "This browser only");
}

async function refresh() {
  for (const p of everyone()) {
    try { await readStatus(p); }
    catch (e) { p.share = 0; p.key = null; p.version = ""; log(`${p.name}: ${e.message}`); }
  }
  render();
}

// One thing at a time: two requests to one board at once mix up its replies.
function guard(fn) {
  return async () => {
    if (busy) return;
    busy = true; render();
    try { await fn(); }
    catch (e) { log(`error: ${e.message}`); throw e; }
    finally { busy = false; $("prompt").hidden = true; await refresh().catch(() => {}); }
  };
}

// Two tabs talking to one board mix up each other's messages; the Workbench uses the same lock.
function claim() {
  if (haveLock || !navigator.locks) return Promise.resolve(true);
  return new Promise(resolve => navigator.locks.request("dabao-board", { ifAvailable: true }, lock => {
    if (!lock) { resolve(false); return; }
    haveLock = true; resolve(true);
    return new Promise(() => {});               // held until this tab closes
  }));
}

async function attach(device) {
  if (boards.some(b => b.device === device)) return;
  if (!(await claim())) { log("another tab holds the board: close it, then add the board again"); return; }
  if (!device.opened) await device.open();
  const used = new Set(boards.map(b => b.name));
  const name = ["Board A", "Board B", "Board C"].find(n => !used.has(n)) ?? `Board ${boards.length + 1}`;
  boards.push(new BoardParty(device, name));
  log(`${name} connected ("${device.productName}")`);
}

async function addBoard() {
  const [device] = await navigator.hid.requestDevice({ filters: [{ vendorId: VID, productId: PID, usagePage: USAGE_PAGE }] });
  if (!device) { log("no board was picked"); return; }
  await attach(device);
}

async function createKey() {
  const list = everyone();
  if (list.some(p => p.share) && !confirm("This replaces the share each of these parties holds now. Go on?")) return;
  out("keygen-out", "Working…");
  try {
    const { key, check } = await keygen(list, turn);
    out("keygen-out", `New key created between ${list.length} parties; any 2 can sign.\nPublic key ${key}\nAll parties report the same ${check}.`, "good");
    log(`new shared key ${key}, ${check}`);
  } catch (e) { out("keygen-out", `No key was created: ${e.message}`, "bad"); throw e; }
}

async function signMessage() {
  const names = [...$("signers").querySelectorAll("input:checked")].map(i => i.value);
  const pair = everyone().filter(p => names.includes(p.name));
  if (pair.length !== 2) { out("sign-out", "Pick exactly two parties.", "bad"); return; }
  if (hex(pair[0].key) !== hex(pair[1].key) || pair[0].check !== pair[1].check) { out("sign-out", "These two do not hold shares of the same key.", "bad"); return; }
  const text = $("msg").value;
  if (!text) { out("sign-out", "Type a message to sign.", "bad"); return; }
  out("sign-out", "Working…");
  try {
    const message = utf8(text);
    const signature = await sign(pair[0], pair[1], message, turn);
    const xonly = pair[0].key.subarray(1);
    const ok = await bip340Verify(xonly, message, signature);
    out("sign-out", `Signed by ${pair[0].name} and ${pair[1].name}.\nMessage: ${text}\nPublic key (x-only): ${hex(xonly)}\nSignature: ${hex(signature)}\nChecked by this page with separate arithmetic: ${ok ? "VALID" : "NOT VALID"}`, ok ? "good" : "bad");
    log(`signature ${hex(signature)} ${ok ? "valid" : "NOT VALID"}`);
  } catch (e) { out("sign-out", `Not signed: ${e.message}`, "bad"); throw e; }
}

// ---------------------------------------------------------------- Bitcoin test network
const API = () => `https://mempool.space/${$("net").value}`;
const DUST = 546n;
let btc = null;                                 // { xonly, q, address } of the key the holders agree on

async function renderBitcoin() {
  const holders = everyone().filter(p => p.share);
  const agreed = holders.length > 1 && holders.every(p => hex(p.key) === hex(holders[0].key) && p.check === holders[0].check);
  const xonly = agreed ? holders[0].key.subarray(1) : null;
  if (!xonly) btc = null;
  else if (!btc || hex(btc.xonly) !== hex(xonly)) {
    const q = await taprootOutputKey(xonly);
    btc = { xonly, q, address: p2trAddress(q) };
    $("btc-coins").textContent = "not checked yet";
  }
  $("btc-addr").textContent = btc ? btc.address : "create a key first";
  const faucet = { signet: "https://signetfaucet.com/", testnet4: "https://testnet.help/en/btcfaucet/testnet" }[$("net").value];
  $("btc-faucet").href = faucet;
  $("btc-faucet").textContent = new URL(faucet).hostname;
  $("b-btc-check").disabled = busy || !btc;
  $("b-btc-send").disabled = busy || !btc;
}

async function coins() {
  const r = await fetch(`${API()}/api/address/${btc.address}/utxo`);
  if (!r.ok) throw new Error(`mempool.space answered ${r.status}`);
  const list = (await r.json()).map(u => ({ txid: u.txid, vout: u.vout, value: BigInt(u.value), confirmed: !!u.status?.confirmed }));
  const total = list.reduce((a, u) => a + u.value, 0n);
  $("btc-coins").textContent = list.length ? `${total} satoshi in ${list.length} coin${list.length > 1 ? "s" : ""}` : "none yet";
  return list;
}

async function sendBitcoin() {
  const names = [...$("signers").querySelectorAll("input:checked")].map(i => i.value);
  const pair = everyone().filter(p => names.includes(p.name));
  if (pair.length !== 2) { out("btc-out", "Pick exactly two parties in step 3.", "bad"); return; }
  out("btc-out", "Looking for coins…");
  try {
    const list = await coins();
    if (!list.length) throw new Error("this address has no coins yet: get some from the faucet, wait a few seconds and try again");
    const coin = list.reduce((a, u) => (u.value > a.value ? u : a));
    const fees = await (await fetch(`${API()}/api/v1/fees/recommended`)).json();
    const rate = BigInt(Math.max(2, Math.ceil(Number(fees.fastestFee) || 1) + 1));     // satoshi per virtual byte
    const script = p2trScript(btc.q);
    const tx = {
      version: 2, locktime: 0,
      inputs: [{ txid: coin.txid, vout: coin.vout, sequence: 0xfffffffd, witness: [new Uint8Array(64)] }],
      outputs: [{ value: 0n, script: noteScript(utf8($("btc-note").value)) }, { value: 0n, script }],
    };
    const fee = BigInt(vsize(tx)) * rate;
    if (coin.value < fee + DUST) throw new Error(`the largest coin (${coin.value} satoshi) is too small to pay the fee (${fee})`);
    tx.outputs[1].value = coin.value - fee;
    const sighash = await taprootSighash(tx, 0, [{ value: coin.value, script }]);
    out("btc-out", `Spending ${coin.value} satoshi, fee ${fee}. The parties now sign the hash ${hex(sighash)}…`);
    const signature = await sign(pair[0], pair[1], sighash, turn, true);
    if (!(await bip340Verify(btc.q, sighash, signature))) {
      throw new Error("the signature is not one for this address. Boards need firmware 0.10.0 for Bitcoin; nothing was sent");
    }
    tx.inputs[0].witness = [signature];
    const id = await txid(tx);
    const sent = await fetch(`${API()}/api/tx`, { method: "POST", body: hex(serialize(tx)) });
    const reply = (await sent.text()).trim();
    if (!sent.ok) throw new Error(`the network refused the transaction: ${reply}`);
    if (reply !== id) throw new Error(`the network reports another transaction id (${reply}) than this page computed (${id})`);
    const box = $("btc-out");
    box.textContent = "";
    const link = el("a", "", `${API()}/tx/${id}`);
    link.href = `${API()}/tx/${id}`; link.target = "_blank"; link.rel = "noopener";
    box.append(el("span", "good", `Accepted by the Bitcoin ${$("net").value} network.\nSigned by ${pair[0].name} and ${pair[1].name}.\nTransaction: `), link);
    log(`bitcoin ${$("net").value} transaction ${id}`);
  } catch (e) { out("btc-out", `Not sent: ${e.message}`, "bad"); throw e; }
}

async function runDemo() {
  const lines = [];
  const say = line => { lines.push(line); out("demo-out", lines.join("\n")); };
  try { const r = await demo(say); out("demo-out", lines.join("\n"), r.pass ? "good" : "bad"); }
  catch (e) { say(`The demo stopped: ${e.message}`); out("demo-out", lines.join("\n"), "bad"); throw e; }
}

// ---------------------------------------------------------------- the firmware file check
// The same check as the Workbench: each file is fingerprinted (SHA-256) in the browser and lands in
// its slot by content, whatever it is called. A file of another project, or an unknown one, is
// listed underneath and never fills a slot.
const LOADER = "395fabaad8d83f76bf9c98c11da07a3bdff8529fc685265268560d61e6758fd7";
export const FIRMWARE = { label: "Seedless MPC signer 0.10.0", files: {
  "loader.uf2": LOADER,
  "xous.uf2": "a39587fb905dbcacf3a061698b9d668bf057f16cc5cec7d81f5c4fab8c5d4b2f",
  "apps.uf2": "ae6d6765665bd5eda54b4b33fee7834a20a682c7dae5964a6685a391cec021ac" } };
// Files of the other projects' releases, only to say "wrong project" instead of "unknown file".
const OTHER_FIRMWARE = {
  "860561c3bc44087abd05f74daa8281c7286e31034d338bc0365a87ddb8816c32": "touch-to-confirm signer 0.5.0",
  "99ac1b9bfc3014ec12c8e9b38af068d70dcf3a64893aa082bd08c4a4bc1ab936": "touch-to-confirm signer 0.5.0",
  "fdd80b198106f7e2a8120e2ac5740b5895ca9f1e1a1d206a3fe4e3b5d3959296": "touch-to-confirm signer 0.5.0",
  "4f358f7f4039dfe7e333679caa1af35482d3207b8b7db45c59b19df81e004b3b": "Antelope signer 0.6.0",
  "cfb3a56b8e90e2ceaa5d5e19257b5cdbb0aa2c8e3cbe0e0186f8d23f508c8d1f": "Antelope signer 0.6.0",
  "6d9207770d618fad0bf00d0f0f566685b6c69bd016b71cad4cbccb199c34feff": "security key 0.1.1",
  "46fec7fe67588894504e3fadaa53a585fe053411f31ab10db3a29694ff5eadf6": "security key 0.1.1",
  "dd3ed902007d5a30aede44b98d3859873be050b13c3cf4208a9fd7413a2b929d": "display signer 0.7.1",
  "747746880979939947e72c00399688a5a6b1f74e096ffc2d1c275a471b529f97": "display signer 0.7.1",
};
const ORDER = ["loader.uf2", "xous.uf2", "apps.uf2"];

function fwDraw(box) {
  const slots = box.querySelector(".slots");
  slots.textContent = "";
  ORDER.forEach((name, i) => {
    const got = box.fw.slots[name];
    const slot = el("div", `slot${got ? " ok" : ""}`);
    slot.append(el("span", "slot-n", got ? "✓" : String(i + 1)), el("b", "", name),
      el("span", "slot-s", got ? `${got.file} · ${(got.size / 1024).toFixed(0)} KB` : "waiting"),
      el("span", "slot-h mono", `${FIRMWARE.files[name].slice(0, 12)}…`));
    slot.title = `Published fingerprint (SHA-256): ${FIRMWARE.files[name]}`;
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
  for (const t of box.fw.strays) strays.append(el("li", "bad", t));
  if (done || box.fw.strays.length) {
    const again = el("button", "quiet small", "Start over");
    again.onclick = () => { box.fw = { slots: {}, strays: [], busy: false }; fwDraw(box); };
    msg.append(" ", again);
  }
}

export async function fwAdd(box, files) {
  box.fw.busy = true; box.fw.strays = []; fwDraw(box);
  for (const f of files) {
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", await f.arrayBuffer())));
    const here = ORDER.find(n => FIRMWARE.files[n] === hash);
    if (here) box.fw.slots[here] = { file: f.name, size: f.size };
    else box.fw.strays.push(OTHER_FIRMWARE[hash] ? `✗ ${f.name} belongs to the ${OTHER_FIRMWARE[hash]}, not to this project. Don't mix them.`
      : `✗ ${f.name} is not one of the published files (its fingerprint starts ${hash.slice(0, 12)}…). Don't install it.`);
  }
  box.fw.busy = false; fwDraw(box);
  log(`file check (${FIRMWARE.label}): ${ORDER.filter(n => box.fw.slots[n]).length} of 3 files in place, ${box.fw.strays.length} rejected`);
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

async function start() {
  for (const box of document.querySelectorAll(".fwbox")) fwInit(box);
  page = await PageParty.create("This browser", SHARE_KEY);
  if (navigator.hid) {
    for (const d of await navigator.hid.getDevices()) if (d.vendorId === VID && d.productId === PID) await attach(d).catch(e => log(e.message));
    navigator.hid.addEventListener("disconnect", e => {
      const i = boards.findIndex(b => b.device === e.device);
      if (i >= 0) { log(`${boards[i].name} was unplugged`); boards.splice(i, 1); render(); }
    });
  } else log("this browser has no WebHID: boards need Chrome or Edge on a computer. The demo below works anywhere.");
  $("b-add").onclick = guard(addBoard);
  $("b-refresh").onclick = guard(async () => {});
  $("b-keygen").onclick = guard(createKey);
  $("b-sign").onclick = guard(signMessage);
  $("b-demo").onclick = guard(runDemo);
  $("b-btc-check").onclick = guard(async () => { try { await coins(); out("btc-out", ""); } catch (e) { out("btc-out", `Could not check: ${e.message}`, "bad"); throw e; } });
  $("b-btc-send").onclick = guard(sendBitcoin);
  $("net").onchange = () => { $("btc-coins").textContent = "not checked yet"; render(); };
  await refresh();
}

if (typeof document !== "undefined" && document.getElementById("parties")) {
  start().catch(e => { log(`could not start: ${e.message}`); setState("none", "Not started"); });
}
