// Seedless Remote MPC signer: one key shared between Dabao boards and this browser (FROST, secp256k1, BIP-340; 2-of-2 or 2-of-3).
//
// This page does two jobs:
//  * it carries the messages between the parties. Nothing it carries lets it sign or learn the key:
//    the one secret message of key setup travels encrypted from party to party;
//  * it is a party itself: mpc.wasm is the board's own signing code, built for the browser.
// The page makes no network request except loading its own files, with two exceptions that only
// happen when asked for: mempool.space for the Bitcoin test (step 4), and public Nostr relays when a
// signer in another place is invited (nostr.js; the relays carry encrypted notes they cannot read).

import { hex, unhex, utf8, bip340Verify } from "./secp.js";
import { taprootOutputKey, p2trAddress, p2trScript, noteScript, serialize, parse, txid, vsize, taprootSighash } from "./btc.js";
import { Session, newSecret, RELAYS, eventId, bech32, publish } from "./nostr.js";

// ---------------------------------------------------------------- constants
const VID = 0x1d50, PID = 0x6197, USAGE_PAGE = 0xff00, TYPE_CUSTOM = 0x02;
const CMD = { VERSION: 2, STATUS: 16, K1: 17, K2: 18, K3: 19, S1: 20, S2: 21, PACKAGE: 22, COMBINE: 23, USE_NEXT: 24 };
const ERRORS = { 1: "not approved", 2: "invalid request", 3: "unsupported", 4: "busy", 5: "internal error", 6: "not ready" };
const TOUCH_MS = 21000;                         // the board waits 15 s for a touch
// Where this browser keeps its share. "?slot=name" in the address picks a second, separate share on
// the same computer: for trying remote signing with two tabs, without boards.
const SLOT = typeof location !== "undefined" ? /^[a-z0-9]{1,12}$/.exec(new URLSearchParams(location.search).get("slot") ?? "")?.[0] : null;
const SHARE_KEY = "dabao-mpc-share-v2" + (SLOT ? "-" + SLOT : "");
const APPROVE_MS = 180000;                      // how long a person far away gets to approve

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
// 5: 1 to sign for the key's Taproot output key, 11: 1 for the party's next key, not the one in use}.
function request(command, { id, data, parts, total, taproot, shown, next } = {}) {
  const m = new Map([[1, command]]);
  if (id !== undefined) m.set(2, id); else if (data) m.set(2, data);
  if (parts) m.set(3, parts);
  if (total) m.set(4, total);
  if (taproot) m.set(5, 1);
  if (shown) m.set(10, shown);                  // what `data` is made from, for a board with a display
  if (next) m.set(11, 1);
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
    this.where = "sealed inside the board's chip. The board is plugged into this computer";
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
  async ask(message, timeoutMs = 5000) { return answer(await this.raw(message, timeoutMs), this.name); }
  // The reply as the board sent it (for a carrier that passes it on unread).
  async raw(message, timeoutMs = 5000) {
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
    return r.subarray(1);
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
// For a test outside a browser: the bytes of mpc.wasm, read from a file.
export async function useWasm(bytes) { wasmModule = await WebAssembly.compile(bytes); }
async function loadWasm() {
  if (!wasmModule) {
    const bytes = await (await fetch("mpc.wasm")).arrayBuffer();
    log(`loaded mpc.wasm, SHA-256 ${hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)))}`);
    wasmModule = await WebAssembly.compile(bytes);
  }
  return wasmModule;
}

export class PageParty {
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
  async ask(message) { return answer(await this.raw(message), this.name); }
  async raw(message) {
    const w = this.wasm, ptr = w.alloc(message.length);
    new Uint8Array(w.memory.buffer).set(message, ptr);
    const len = w.handle(ptr, message.length);
    w.dealloc(ptr, message.length);
    return new Uint8Array(w.memory.buffer).slice(w.reply_ptr(), w.reply_ptr() + len);
  }
  approve() { this.approved = true; }           // called only from a click of the person at the page
}

// ---------------------------------------------------------------- a party that is somewhere else
// Its requests travel as encrypted notes through relays to the other person's page, which passes
// the signing ones on to that person's board or browser share after they approve. `call` sends
// one request and waits for its reply.
export class RemoteParty {
  kind = "remote"; share = 0; of = 0; key = null; check = ""; version = "";
  constructor(call, name) { this.call = call; this.name = name; this.where = "with the other person, in another place"; }
  // `about` says what the bytes to sign are, so the other person's page can show and check them
  async ask(message, timeoutMs = 5000, about) {
    return answer(await this.call(message, timeoutMs > 5000 ? APPROVE_MS : 20000, about), this.name);
  }
  approve() {}                                  // its owner approves on their own page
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
  // A next key, held beside the one in use (firmware 0.14.0). Older software does not know the
  // question and answers it as the plain one: `twoKeys` is false for it.
  p.next = null; p.twoKeys = false;
  if (p.kind === "remote") return;
  let n;
  try { n = await p.ask(request(CMD.STATUS, { next: true })); } catch (e) { return; }
  const text = n.get(6) ?? "";
  p.twoKeys = /next share/.test(text);
  const next = /holds next share (\d) of (\d), setup check (\w+)/.exec(text);
  if (next) p.next = { share: Number(next[1]), of: Number(next[2]), check: next[3], key: n.get(8) };
}
export { readStatus };

// A new key between `list` (2 or 3 parties); any two will sign. `turn(party, what)` runs just before a
// party needs its owner (a touch on a board, the click already given for this page).
// With `next`, every party keeps the share it holds and stores the new one beside it.
export async function keygen(list, turn = () => {}, next = false) {
  const n = list.length;
  if (n < 2 || n > 3) throw new Error("a key is split between 2 or 3 parties");
  // software that does not know of a next key would write the new share over the one it holds
  const old = next && list.find(p => !p.twoKeys);
  if (old) throw new Error(`${old.name} can't hold a next key: it needs firmware 0.14.0. Nothing was changed`);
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
    const m = await list[i].ask(request(CMD.K3, { parts, next }), TOUCH_MS);
    keys.push(hex(m.get(8))); checks.push(m.get(6));
  }
  await turn(null);
  if (new Set(keys).size !== 1) throw new Error("the parties disagree about the shared key");
  if (new Set(checks).size !== 1) throw new Error(`the parties saw different setups (${checks.join(" / ")}). Do not use this key.`);
  return { key: keys[0], check: checks[0] };
}

// One signature by two parties that hold shares of the same key: for the key itself, or with
// `taproot` for its Taproot output key (what a Bitcoin address of this key checks against).
// One of the two may be in another place; `about` tells that party's page what the message is.
// With `next`, both sign with their share of the next key, not of the one in use.
export async function sign(a, b, message, turn = () => {}, taproot = false, about, next = false) {
  const pair = a.kind === "remote" ? [b, a] : [a, b], commitments = [], shares = [];
  if (pair[0].kind === "remote") throw new Error("one of the two signers must be at this computer");
  if (next && pair.some(p => !p.next)) throw new Error("both signers must hold a share of the next key");
  const held = p => (next ? p.next : p);
  if (held(pair[0]).share === held(pair[1]).share) throw new Error(`both are share ${held(pair[0]).share}: that is one share twice, and a signature needs two different shares`);
  const far = pair[1].kind === "remote";
  // A board with a display (firmware 0.11.0) is given what the message is made from: it works the
  // message out again and shows the words or the payment, not a fingerprint. Other parties ignore this.
  // For a Nostr note that is the note's own words.
  // For a Bitcoin payment the board is given the transaction and the coins it spends, and shows the
  // amounts, where they go and the fee.
  let shown;
  if (about?.nostr) shown = utf8(JSON.stringify([0, hex(held(pair[0]).key.subarray(1)), about.nostr.created_at, 1, [], about.nostr.content]));
  else if (about?.btc && about.btc.spent.every(c => c.script.length < 2 * 0xfd)) {
    const u64 = v => { v = BigInt(v); const o = []; for (let i = 0; i < 8; i++) { o.push(Number(v & 255n)); v >>= 8n; } return o; };
    shown = Uint8Array.from([...utf8("btc1"), about.btc.index, ...unhex(about.btc.tx),
      ...about.btc.spent.flatMap(c => [...u64(c.value), c.script.length / 2, ...unhex(c.script)])]);
  }
  for (const p of pair) {
    await turn(p, "approve signing");
    commitments.push(tag(held(p).share, (await p.ask(request(CMD.S1, { data: message, shown, next }), TOUCH_MS, about)).get(8)));
  }
  await turn(null);
  // the public arithmetic stays here when the other party is far away
  const pkg = (await pair[0].ask(request(CMD.PACKAGE, { data: message, parts: commitments }))).get(8);
  for (const p of pair) shares.push(tag(held(p).share, (await p.ask(request(CMD.S2, { data: pkg, taproot, next }))).get(8)));
  return (await pair[far ? 0 : 1].ask(request(CMD.COMBINE, { data: pkg, parts: shares, taproot, next }))).get(8);
}

// A party makes its next key the one in use and erases the share of the key that was. Its owner
// approves: this cannot be undone.
export async function useNext(p, turn = () => {}) {
  await turn(p, "change to the next key and erase the old share");
  const m = await p.ask(request(CMD.USE_NEXT), TOUCH_MS);
  await turn(null);
  return { key: hex(m.get(8)), check: m.get(6) };
}

// ---------------------------------------------------------------- the three-party demo (no boards)
// `show` is told each thing as it happens, with its result, for a page that plays it back as scenes.
export async function demo(say = () => {}, show = () => {}) {
  const parties = [];
  for (const name of ["Party 1", "Party 2", "Party 3"]) parties.push(await PageParty.create(name, null));
  const yes = p => { p?.approve(); };
  const { key, check } = await keygen(parties, yes);
  show({ scene: 1, kind: "key", key, check });
  say(`Key created. Public key ${key}; all three parties report the same ${check}.`);
  for (const p of parties) await readStatus(p);
  const message = utf8("any two will do");
  const results = [];
  for (const [i, j] of [[0, 1], [0, 2], [1, 2]]) {
    const signature = await sign(parties[i], parties[j], message, yes);
    const ok = await bip340Verify(unhex(key).subarray(1), message, signature);
    const changed = await bip340Verify(unhex(key).subarray(1), utf8("any two will do!"), signature);
    results.push(ok && !changed);
    show({ scene: 2, kind: "pair", a: i, b: j, sig: hex(signature).slice(0, 16), ok, changed });
    say(`${parties[i].name} + ${parties[j].name}: signature ${hex(signature).slice(0, 24)}… ${ok ? "valid" : "NOT VALID"}; for a changed message: ${changed ? "ACCEPTED (wrong)" : "rejected"}.`);
  }
  const q = await taprootOutputKey(unhex(key).subarray(1));
  const forAddress = await sign(parties[0], parties[2], message, yes, true);
  const taprootOk = await bip340Verify(q, message, forAddress) && !(await bip340Verify(unhex(key).subarray(1), message, forAddress));
  results.push(taprootOk);
  show({ scene: 2, kind: "address", address: p2trAddress(q), ok: taprootOk });
  say(`Bitcoin address of this key: ${p2trAddress(q)}. A signature for it: ${taprootOk ? "valid" : "NOT VALID"}.`);
  // one party alone, and a party that was not asked
  let alone = "refused";
  try {
    const c = tag(1, (await (yes(parties[0]), parties[0].ask(request(CMD.S1, { data: message })))).get(8));
    await parties[0].ask(request(CMD.PACKAGE, { data: message, parts: [c] }));
    alone = "ACCEPTED (wrong)";
  } catch (e) { /* expected */ }
  show({ scene: 3, kind: "alone", ok: alone === "refused" });
  say(`One share alone: ${alone}.`);
  let unasked = "refused";
  try { await parties[1].ask(request(CMD.S1, { data: message })); unasked = "SIGNED (wrong)"; } catch (e) { /* expected */ }
  show({ scene: 3, kind: "unasked", ok: unasked === "refused" });
  say(`A party nobody approved: ${unasked}.`);
  // changing keys: a next key beside the one in use, tried, then put in use
  const rotated = await demoRotation(parties, key, yes, say, show);
  results.push(rotated);
  const pass = results.every(Boolean) && alone === "refused" && unasked === "refused";
  show({ scene: 4, kind: "end", ok: pass });
  say(pass ? "All checks passed." : "A CHECK FAILED.");
  return { pass, key, check, shares: parties.map(p => `${p.share} of ${p.of}`) };
}

// The three parties change to a new key: true if every check on the way holds.
async function demoRotation(parties, oldKey, yes, say, show = () => {}) {
  const message = utf8("a new key"), x = k => unhex(k).subarray(1);
  const { key: newKey } = await keygen(parties, yes, true);
  for (const p of parties) await readStatus(p);
  const beside = newKey !== oldKey && parties.every(p => hex(p.key) === oldKey && p.next && hex(p.next.key) === newKey);
  show({ scene: 4, kind: "next", ok: beside });
  say(`A next key was created beside the one in use: ${beside ? "every party holds both" : "NOT HELD BY ALL"}.`);
  const withOld = await sign(parties[0], parties[1], message, yes);
  const withNew = await sign(parties[1], parties[2], message, yes, false, undefined, true);
  const both = await bip340Verify(x(oldKey), message, withOld) && await bip340Verify(x(newKey), message, withNew)
    && !(await bip340Verify(x(oldKey), message, withNew));
  show({ scene: 4, kind: "both", ok: both });
  say(`Before the change, each key signs for itself only: ${both ? "yes" : "NO"}.`);
  for (const p of parties) await useNext(p, yes);
  for (const p of parties) await readStatus(p);
  const changed = parties.every(p => hex(p.key) === newKey && !p.next);
  const after = await sign(parties[0], parties[2], message, yes);
  const signs = await bip340Verify(x(newKey), message, after) && !(await bip340Verify(x(oldKey), message, after));
  show({ scene: 4, kind: "switch", ok: changed && signs });
  say(`After the change the new key is the one in use, and the old shares are erased: ${changed && signs ? "yes" : "NO"}.`);
  let again = "refused";
  try { await useNext(parties[0], yes); again = "ACCEPTED (wrong)"; } catch (e) { /* expected: there is no next key now */ }
  show({ scene: 4, kind: "again", ok: again === "refused" });
  say(`Changing keys with no next key: ${again}.`);
  return beside && both && changed && signs && again === "refused";
}

// ---------------------------------------------------------------- the page
const $ = id => document.getElementById(id);
const boards = [];
let page = null, busy = false, haveLock = false;
let far = null;                                 // the session with a signer in another place, if any
const here = () => [...boards, ...(page ? [page] : [])];
const everyone = () => [...here(), ...(far?.peer ? [far.peer] : [])];

// What a party is called on the page: whose it is and which share, the same words in both windows.
// A board can't say which one it is, so the person picks a colour for it once. The page remembers
// the colour by what the board holds (the key's setup check and its share number), in this browser.
const COLOURS = ["Black", "Green", "Blue", "Red", "White"];
const NICK_KEY = "dabao-mpc-board-names";
const nicks = () => { try { return JSON.parse(localStorage.getItem(NICK_KEY) ?? "{}"); } catch (e) { return {}; } };
const nickId = p => (p.share && p.check ? `${p.check}:${p.share}` : null);
function nick(p) {
  if (p.kind !== "board") return "";
  if (p.nick === undefined && nickId(p)) p.nick = nicks()[nickId(p)] ?? undefined;
  return COLOURS.includes(p.nick) ? p.nick : "";
}
function setNick(p, colour) {
  p.nick = colour;
  if (!nickId(p)) return;
  const all = nicks();
  if (colour) all[nickId(p)] = colour; else delete all[nickId(p)];
  try { localStorage.setItem(NICK_KEY, JSON.stringify(all)); } catch (e) { /* private window: kept until reload */ }
}

function label(p) {
  if (!p.share) return p.kind === "remote" ? "Their signer" : nick(p) ? `Board ${nick(p)}` : p.name;
  if (p.kind === "board") return `${nick(p) ? "Board " + nick(p) : "Your board"} (share ${p.share})`;
  if (p.kind === "page") return `This browser (share ${p.share})`;
  return `${p.remoteKind === "page" ? "Their browser" : "Their board"} (share ${p.share})`;
}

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

// Shown while a board waits for its owner: which board, what for, and how long is left.
const TOUCH_S = 15;                             // the board waits this long for a touch
let promptTimer = null;
function prompt(title, sub, colour, seconds) {
  const box = $("prompt");
  clearInterval(promptTimer);
  box.textContent = "";
  box.className = "prompt" + (colour ? ` c-${colour.toLowerCase()}` : "");
  const words = el("div", "prompt-words");
  words.append(el("div", "prompt-title", title), el("div", "prompt-sub", sub));
  box.append(words);
  if (seconds) {
    const left = el("div", "prompt-secs", String(seconds)), bar = el("div", "prompt-bar");
    bar.append(el("div"));
    box.append(left, bar);
    const end = Date.now() + seconds * 1000;
    promptTimer = setInterval(() => {
      if (box.hidden) { clearInterval(promptTimer); return; }
      left.textContent = String(Math.max(0, Math.ceil((end - Date.now()) / 1000)));
    }, 250);
  }
  box.hidden = false;
}

function turn(p, what) {
  const box = $("prompt");
  if (far?.role === "host" && far.flow) {
    if (p && p.kind !== "remote") flowSet(0, "now");
    else if (p) { flowSet(0, "done"); flowSet(1, "done"); flowSet(2, "now"); }
    else if (far.flow[2].state === "now") { flowSet(2, "done"); flowSet(3, "now"); }
  }
  if (p && p.kind === "board") {
    prompt(`Touch now: ${label(p)}`, `Plugged into this computer. To ${what}.`, nick(p), TOUCH_S);
    setState("touch", "Touch your board");
  } else if (p && p.kind === "remote") {
    prompt("Waiting for the other person", `They approve in their own window: ${label(p)}`, "", 0);
    setState("touch", "Waiting for the other person");
  } else {
    box.hidden = true;
    if (p) p.approve();                         // this page: the click that started this is the approval
  }
}

// ---------------------------------------------------------------- where the visitor is
// The six steps with boards. A step that can't be done yet is folded to one line that says what
// is missing; one that was done in this window is ticked. `did` is only what this window saw.
const did = { sign: false, btc: false, note: false, rot: false };
function renderSteps(list, holders, same) {
  const local = here().length, guest = far?.role === "guest";
  const needKey = "Create a shared key first (step 2).";
  const steps = {
    1: { done: local >= 2 },
    2: { lock: !holders.length && local < 2 ? "Add a board first (step 1): a key needs 2 or 3 parties." : guest && !holders.length ? "A key is made where all its parties are: not from this window." : "", done: same },
    3: { lock: holders.length < 2 ? needKey : "", done: did.sign },
    4: { lock: same ? "" : needKey, done: did.btc },
    5: { lock: same ? "" : needKey, done: did.note },
    6: { lock: same ? "" : needKey, done: did.rot },
  };
  for (const [n, st] of Object.entries(steps)) {
    const box = $(`s${n}`), tab = document.querySelector(`#stepbar a[data-step="${n}"]`);
    const state = st.lock ? "locked" : st.done ? "done" : "ready";
    box.classList.toggle("locked", !!st.lock);
    const msg = box.querySelector(".lockmsg");
    if (msg) msg.textContent = st.lock ?? "";
    tab.className = state;
    tab.title = st.lock || (st.done ? "Done" : "Ready");
  }
}

function render() {
  const list = everyone();
  const box = $("parties");
  box.textContent = "";
  for (const p of list) {
    const card = el("div", "party" + (p.share ? ` has s${p.share}` : ""));
    card.append(el("h3", "", label(p)), el("p", "where", `Share kept ${p.where}`));
    const dl = el("dl");
    const row = (k, v, mono) => dl.append(el("dt", "", k), el("dd", mono ? "mono" : "", v));
    row("Software", p.version || "–");
    row("Holds", p.share ? `share ${p.share} of ${p.of}` : "no share");
    if (p.key) { row("Shared key", hex(p.key), true); row("Setup check", p.check, true); }
    if (p.next) { row("Next key", hex(p.next.key), true); row("Its setup check", p.next.check, true); }
    card.append(dl);
    if (p.kind === "board") {
      if (p.nick && nickId(p) && nicks()[nickId(p)] !== p.nick) setNick(p, p.nick);   // a new key: keep the colour
      const pick = el("select", "small");
      pick.title = "Which board is this? Unplug the other one if you are not sure.";
      for (const c of ["", ...COLOURS]) { const o = el("option", "", c ? `Board ${c}` : "Colour of this board…"); o.value = c; pick.append(o); }
      pick.value = nick(p);
      pick.disabled = busy;
      pick.onchange = () => { setNick(p, pick.value); render(); };
      card.append(pick);
      const drop = el("button", "quiet small", "Remove from this window");
      drop.disabled = busy;
      drop.onclick = guard(() => detach(p));
      card.append(drop);
    }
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
    const row = el("label");
    const input = el("input");
    input.type = "checkbox"; input.value = p.name;
    // with a signer far away, the usual pair is that one and the first one here
    input.checked = kept.size ? kept.has(p.name) : far?.peer?.share ? (p === far.peer || p === holders[0]) : k < 2;
    row.append(input, ` ${label(p)}`);
    signers.append(row);
  });
  if (!holders.length) signers.append(el("span", "note", "Nobody holds a share yet: create a key first."));

  // With a key already here, creating one is the rare and risky step: keep it folded away.
  const hasKey = here().some(p => p.share), fold = $("keygen-box");
  if (fold.dataset.has !== String(hasKey)) { fold.dataset.has = String(hasKey); fold.open = !hasKey; }
  $("keygen-sum").textContent = hasKey ? "Done: the parties here already hold a key. Open this only to replace it." : "";
  const local = here().length;
  $("b-keygen").textContent = local < 2 ? "Add a board first: a key needs 2 or 3 parties" : `Create a new shared key between the ${local} parties at this computer`;
  $("b-keygen").disabled = busy || local < 2 || local > 3 || far?.role === "guest";
  $("b-sign").disabled = busy || holders.length < 2;
  $("b-add").disabled = busy || !navigator.hid;
  $("b-refresh").disabled = busy;
  $("b-demo").disabled = busy;
  renderSteps(list, holders, same);
  if (far) $("remote-box").open = true;
  renderFar();
  renderBitcoin().catch(e => log(`bitcoin: ${e.message}`));
  renderRotate().catch(e => log(`new key: ${e.message}`));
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
  const msg = $("add-msg");
  if (!(await claim())) {
    msg.textContent = "Another tab of this browser is using the boards. Close the other tabs that show this page or the Workbench, then reload this page.";
    msg.hidden = false;
    log("another tab holds the board: close it, then add the board again");
    return;
  }
  msg.hidden = true;
  if (!device.opened) await device.open();
  const used = new Set(boards.map(b => b.name));
  const name = ["Board A", "Board B", "Board C"].find(n => !used.has(n)) ?? `Board ${boards.length + 1}`;
  boards.push(new BoardParty(device, name));
  log(`${name} connected ("${device.productName}")`);
}

// Take a board out of this window, so another window can use it. The browser forgets it too, or it
// would come back by itself the next time this page loads.
async function detach(p) {
  const i = boards.indexOf(p);
  if (i < 0) return;
  boards.splice(i, 1);
  try { await p.device.close(); } catch (e) { /* already closed */ }
  try { await p.device.forget?.(); } catch (e) { /* older browsers: it stays allowed */ }
  log(`${label(p)} removed from this window`);
}

async function addBoard() {
  const [device] = await navigator.hid.requestDevice({ filters: [{ vendorId: VID, productId: PID, usagePage: USAGE_PAGE }] });
  if (!device) { log("no board was picked"); return; }
  await attach(device);
}

async function createKey() {
  const list = here();                          // a key is made by parties in one place
  if (list.some(p => p.share) && !confirm("This replaces the share each of these parties holds now. Go on?")) return;
  out("keygen-out", "Working…");
  try {
    const { key, check } = await keygen(list, turn);
    out("keygen-out", `New key created between ${list.length} parties; any 2 can sign.\nPublic key ${key}\nAll parties report the same ${check}.`, "good");
    log(`new shared key ${key}, ${check}`);
    $("keygen-box").dataset.has = "true";        // stay open, so the result can be read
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
  const viaFar = pair.some(p => p.kind === "remote");
  if (viaFar) flowStart(); else if (far) { far.flow = null; renderFlow(); }
  try {
    const message = utf8(text);
    const signature = await sign(pair[0], pair[1], message, turn, false, { text });
    const xonly = pair[0].key.subarray(1);
    const ok = await bip340Verify(xonly, message, signature);
    if (viaFar) { flowSet(3, "done"); flowSet(4, ok ? "done" : "fail"); }
    out("sign-out", `Signed by ${label(pair[0])} and ${label(pair[1])}.\nMessage: ${text}\nPublic key (x-only): ${hex(xonly)}\nSignature: ${hex(signature)}\nChecked by this page with separate arithmetic: ${ok ? "VALID" : "NOT VALID"}`, ok ? "good" : "bad");
    log(`signature ${hex(signature)} ${ok ? "valid" : "NOT VALID"}`);
    did.sign ||= ok;
  } catch (e) { if (viaFar) flowFail(e.message); out("sign-out", `Not signed: ${e.message}`, "bad"); throw e; }
}

// ---------------------------------------------------------------- a signer in another place
// One page invites (the host, "Person 1": it asks for signatures), the other opens the invite link
// (the guest, "Person 2": it answers). The link holds a one-time secret after the "#", which browsers
// never send to a server. Whoever has the link can ask the guest to sign, so it goes to one person,
// privately; and still nothing is signed until the guest sees the request, approves it, and (for a
// board) touches it.
const FAR_OK = new Set([CMD.VERSION, CMD.STATUS, CMD.S1, CMD.S2]);   // all a guest ever passes on
const ASKS = {
  [CMD.VERSION]: ["Which software do you run?", "its software version"],
  [CMD.STATUS]: ["Which share do you hold?", "its share number and the shared public key"],
  [CMD.S1]: ["Please sign, round 1 (waits for the other person to approve)", "approved: its round-1 commitment"],
  [CMD.S2]: ["Please sign, round 2", "its half of the signature"],
};
const HOST_STEPS = ["Your side approves first (a board asks for a touch)", "The request goes through the relays, encrypted",
  "The other person reads it, clicks Approve, and touches their board", "Round 2: each side gives its half of the signature",
  "This page joins the two halves and checks the signature"];
const GUEST_STEPS = ["A request arrives through the relays", "You read it and click Approve", "Your side approves (a board asks for a touch)",
  "Your answer goes back through the relays", "Round 2: your side gives its half of the signature"];

function farLog(t) { log(`relay: ${t}`); }

function newFar(role, secret) {
  const f = { role, secret, peer: null, hostHere: [], waiting: new Map(), done: new Map(), asking: null, approved: null, welcomed: false,
    timer: null, wire: [], asked: new Map(), flow: null, saidAs: "", session: null };
  f.session = new Session(secret, role, { log: farLog, onState: () => render(), onWire: farWire,
    onNote: n => (role === "host" ? hostNote(n) : guestNote(n)).catch(e => log(`remote: ${e.message}`)) });
  return f;
}

// Every note that goes out or comes in, in plain words, for the table on the page.
function farWire(w) {
  if (!far) return;
  const n = w.note;
  let words;
  if (n.type === "who") words = "Is anyone there?";
  else if (n.type === "hello") words = n.share ? `I am here, with ${n.kind === "page" ? "a browser share" : "a board"}: share ${n.share} of ${n.of}` : "I am here, with no share yet";
  else if (n.type === "welcome") words = "Welcome: we are connected";
  else if (n.type === "bye") words = "Goodbye: the session is over";
  else if (n.type === "req") {
    let c = -1;
    try { c = cborDecode(unhex(n.cbor), 0)[0].get(1); } catch (e) { /* shown as unknown */ }
    words = (ASKS[c]?.[0] ?? "A request this page does not pass on") + (far.asked.has(n.id) ? " (said again: no answer yet)" : "");
    far.asked.set(n.id, c);
  } else if (n.type === "res") {
    const what = ASKS[far.asked.get(n.id)]?.[1] ?? "an answer";
    words = n.error ? `Answer: no (${n.error})` : `Answer: ${what}`;
  } else words = "a note of an unknown kind";
  far.wire.push({ at: new Date().toLocaleTimeString(), dir: w.dir, words, bytes: w.bytes });
  if (far.wire.length > 200) far.wire.shift();
  renderWire();
}

// The steps of one signature, lit up as they happen.
function flowStart() { if (far) { far.flow = (far.role === "host" ? HOST_STEPS : GUEST_STEPS).map(text => ({ text, state: "todo" })); renderFlow(); } }
function flowSet(i, state) { if (far?.flow) { far.flow[i].state = state; renderFlow(); } }
function flowFail(why) {
  const s = far?.flow?.find(s => s.state === "now") ?? far?.flow?.find(s => s.state === "todo");
  if (s) { s.state = "fail"; s.why = why; renderFlow(); }
}

async function invite() {
  if (far) return;
  far = newFar("host", newSecret());
  await far.session.open();
  // ask who is there until someone answers: a note sent before the other side listens is lost
  far.timer = setInterval(() => { if (far && !far.peer) far.session.send({ type: "who" }); }, 10000);
  log("invited a signer in another place: send them the link, privately");
  render();
}

// One request to the guest; sent again every few seconds until its reply arrives (the guest acts on
// a request once, however often it hears it).
function farCall(message, timeoutMs, about) {
  const session = far?.session;
  if (!session) return Promise.reject(new Error("the session with the other person has ended"));
  const id = hex(crypto.getRandomValues(new Uint8Array(8)));
  const note = { type: "req", id, cbor: hex(message), ...(about ? { about } : {}) };
  return new Promise((resolve, reject) => {
    const again = setInterval(() => session.send(note), 8000);
    const done = fn => v => { clearInterval(again); clearTimeout(limit); far?.waiting.delete(id); fn(v); };
    const limit = setTimeout(done(() => reject(new Error("the other person's page did not answer in time"))), timeoutMs);
    far.waiting.set(id, { resolve: done(resolve), reject: done(reject) });
    session.send(note).then(ok => { if (!ok) log("remote: no relay is connected yet; trying again"); });
  });
}

async function hostNote(n) {
  if (!far || far.role !== "host") return;
  if (n.type === "hello") {
    await far.session.send({ type: "welcome", here: here().filter(p => p.share).map(p => ({ kind: p.kind, share: p.share, of: p.of })) });
    if (!far.peer) {
      far.peer = new RemoteParty(farCall, "Remote signer");
      log("the other person's page joined");
      $("signers").textContent = "";            // so the usual pair is ticked: the one here and this one
    }
    far.peer.remoteKind = n.kind === "page" ? "page" : "board";
    if (!busy) await refresh(); else render();
  } else if (n.type === "res") {
    const w = far.waiting.get(n.id);
    if (!w) return;
    if (n.error) w.reject(new Error(`the other person's page: ${n.error}`)); else w.resolve(unhex(n.cbor));
  } else if (n.type === "bye" && far.peer) {
    log("the other person's page left");
    far.peer = null;
    render();
  }
}

function hangUp() {
  if (!far) return;
  far.session.send({ type: "bye" }).finally(() => far?.session.close()).finally(() => {
    clearInterval(far?.timer);
    for (const w of far?.waiting?.values() ?? []) w.reject(new Error("the session was ended"));
    far = null;
    if (location.hash) history.replaceState(null, "", location.pathname + location.search);
    log("the session with the other person was ended");
    render();
  });
}

// ---- the guest
async function join(secret) {
  far = newFar("guest", secret);
  await far.session.open();
  far.timer = setInterval(() => { if (far && !far.welcomed) hello(); }, 10000);
  hello();
  log("joined a signing session from an invite link");
  render();
}

// The party that answers for this page: the one picked, else the first that holds a share.
function guestParty() {
  const holders = here().filter(p => p.share);
  const theirs = new Set((far?.hostHere ?? []).filter(h => h.kind === "board").map(h => h.share));
  return holders.find(p => p.name === $("far-party").value) ?? holders.find(p => !theirs.has(p.share)) ?? holders[0] ?? null;
}

// Tell the other page what answers here; said again whenever that changes (a board was added).
function hello() {
  const p = guestParty();
  far.saidAs = `${p?.kind}${p?.share}`;
  return far.session.send({ type: "hello", kind: p?.kind ?? "", share: p?.share ?? 0, of: p?.of ?? 0 });
}

function guestReply(id, reply) {
  far.done.set(id, reply);
  return far.session.send({ type: "res", id, ...reply });
}

async function guestNote(n) {
  if (!far || far.role !== "guest") return;
  if (n.type === "welcome") {
    far.hostHere = Array.isArray(n.here) ? n.here.slice(0, 3).map(h => ({ kind: h.kind === "page" ? "page" : "board", share: Number(h.share) || 0 })) : [];
    if (!far.welcomed) { far.welcomed = true; log("the other person's page is connected"); }
    render();
    return;
  }
  if (n.type === "who") { far.welcomed = false; await hello(); return; }
  if (n.type === "bye") { log("the other person ended the session"); far.welcomed = false; render(); return; }
  if (n.type !== "req" || typeof n.id !== "string" || typeof n.cbor !== "string") return;
  const before = far.done.get(n.id);
  if (before) { if (before !== "working") await far.session.send({ type: "res", id: n.id, ...before }); return; }
  let command, data, taproot;
  try { const [m] = cborDecode(unhex(n.cbor), 0); command = m.get(1); data = m.get(2); taproot = m.get(5) === 1; }
  catch (e) { await guestReply(n.id, { error: "that request can't be read" }); return; }
  if (!FAR_OK.has(command)) { await guestReply(n.id, { error: "this page only answers signing requests" }); return; }
  const party = guestParty();
  if (!party) { await guestReply(n.id, { error: "no share at this computer yet" }); return; }
  if (command === CMD.S1) {
    // nothing is passed on yet: first the person here reads what it is and approves
    let view;
    try { view = await describe(data, n.about, party); }
    catch (e) { await guestReply(n.id, { error: `refused without asking: ${e.message}` }); return; }
    if (far.asking) await guestReply(far.asking.id, { error: "replaced by a newer request" });
    far.done.set(n.id, "working");
    far.asking = { id: n.id, cbor: n.cbor, view, party };
    far.approved = null;
    flowStart(); flowSet(0, "done"); flowSet(1, "now");
    log(`a request to sign arrived: ${view.title}`);
    render();
    return;
  }
  if (command === CMD.S2 && (!far.approved || far.approved.party !== party || (far.approved.taproot !== null && far.approved.taproot !== taproot))) {
    await guestReply(n.id, { error: "that is not the signature that was approved here" });
    return;
  }
  if (busy) return;                             // the asker tries again in a few seconds
  far.done.set(n.id, "working");
  try {
    const reply = await party.raw(unhex(n.cbor));
    if (command === CMD.S2) { far.approved = null; flowSet(4, "done"); log(`${label(party)} gave its half of the signature`); }
    await guestReply(n.id, { cbor: hex(reply) });
  } catch (e) { if (command === CMD.S2) flowFail(e.message); await guestReply(n.id, { error: e.message }); }
  if (command === CMD.S2) render();
}

// What the bytes to sign are, checked here: the asker's word is not taken for it.
async function describe(data, about, party) {
  if (!(data instanceof Uint8Array) || !data.length) throw new Error("nothing to sign");
  if (about?.text !== undefined) {
    if (hex(utf8(String(about.text))) !== hex(data)) throw new Error("the message shown is not the message to sign");
    return { title: "a text message", taproot: false, lines: [["Message", String(about.text)]] };
  }
  if (about?.nostr) {
    // a public note of the shared key: this page works out the note's id again from its words
    const n = about.nostr, account = party.key.subarray(1), text = String(n.content);
    if (hex(await eventId(hex(account), Number(n.created_at), 1, [], text)) !== hex(data)) throw new Error("the note shown is not the note to sign");
    return { title: "a public Nostr note", taproot: false, lines: [["Account", bech32("npub", account)], ["Note", text],
      ["Dated", new Date(Number(n.created_at) * 1000).toLocaleString()], ["Mind", "public: anyone can read it, and it cannot be taken back"]] };
  }
  if (about?.btc) {
    const b = about.btc, tx = parse(unhex(b.tx));
    const spent = b.spent.map(s => ({ value: BigInt(s.value), script: unhex(s.script) }));
    if (spent.length !== tx.inputs.length) throw new Error("the transaction's coins are not all described");
    if (hex(await taprootSighash(tx, b.index, spent)) !== hex(data)) throw new Error("the transaction shown is not what would be signed");
    const mine = p2trAddress(await taprootOutputKey(party.key.subarray(1)));
    const total = spent.reduce((a, s) => a + s.value, 0n), paid = tx.outputs.reduce((a, o) => a + o.value, 0n);
    const lines = [["Network", `Bitcoin ${String(b.net).replace(/[^a-z0-9]/g, "")} (test money)`], ["Spends", `${total} satoshi`]];
    for (const o of tx.outputs) {
      if (o.script.length === 34 && o.script[0] === 0x51 && o.script[1] === 0x20) {
        const to = p2trAddress(o.script.subarray(2));
        lines.push(["Pays", `${o.value} satoshi to ${to}${to === mine ? " (the shared key's own address)" : " (ANOTHER address)"}`]);
      } else if (o.script[0] === 0x6a) lines.push(["Note", new TextDecoder().decode(o.script.subarray(2))]);
      else lines.push(["Pays", `${o.value} satoshi to an unusual output ${hex(o.script)}`]);
    }
    lines.push(["Fee", `${total - paid} satoshi`]);
    return { title: "a Bitcoin test transaction", taproot: true, lines };
  }
  return { title: "bytes the asker did not explain", taproot: null, lines: [["Bytes", hex(data)]], warn: "The other page did not say what this is. Approve only if you know these exact bytes." };
}

async function approveFar() {
  const a = far?.asking;
  if (!a) return;
  far.asking = null;
  try {
    flowSet(1, "done"); flowSet(2, "now");
    turn(a.party, "approve signing");
    const reply = await a.party.raw(unhex(a.cbor), TOUCH_MS);
    answer(reply, label(a.party));              // throws if the party refused (no touch, no share)
    far.approved = { taproot: a.view.taproot, party: a.party };
    await guestReply(a.id, { cbor: hex(reply) });
    flowSet(2, "done"); flowSet(3, "done"); flowSet(4, "now");
    log(`approved: ${a.view.title}`);
  } catch (e) { flowFail(e.message); await guestReply(a.id, { error: e.message }); throw e; }
}

async function refuseFar() {
  const a = far?.asking;
  if (!a) return;
  far.asking = null;
  flowFail("you refused");
  await guestReply(a.id, { error: "the other person refused" });
  log(`refused: ${a.view.title}`);
}

// ---- what the page shows about the session
const TITLE = typeof document !== "undefined" ? document.title : "";

function shareChip(share) { return el("span", `share s${share}`, `share ${share}`); }

function signerLine(kind, share, yours) {
  const d = el("div", "mapline");
  d.append(kind === "page" ? (yours ? "This browser" : "Their browser") : (yours ? "Your board" : "Their board"), " ");
  d.append(share ? shareChip(share) : el("span", "note", "(share not read yet)"));
  return d;
}

function mapBox(cls, title, sub, lines) {
  const b = el("div", `mapbox ${cls}`);
  b.append(el("b", "", title), el("span", "note", sub), ...lines);
  return b;
}

// Who is where: this window, the relays in the middle, the other window.
function renderMap() {
  const box = $("far-map");
  box.hidden = !far;
  box.textContent = "";
  if (!far) return;
  const host = far.role === "host", empty = text => [el("div", "mapline note", text)];
  const mine = host ? here().filter(p => p.share) : [guestParty()].filter(Boolean);
  const relays = far.session.status().map(r => {
    const d = el("div", "mapline");
    d.append(el("span", r.open ? "dot on" : "dot"), ` ${r.url.replace("wss://", "")}: ${r.open ? "connected" : "not connected"}`);
    return d;
  });
  let theirs;
  if (host) theirs = far.peer ? [signerLine(far.peer.remoteKind, far.peer.share, false)] : empty("nobody yet: send them the link");
  else theirs = !far.welcomed ? empty("not connected yet") : far.hostHere.length ? far.hostHere.map(h => signerLine(h.kind, h.share, false)) : empty("connected");
  box.append(
    mapBox("me", "This window", host ? "Person 1: asks for the signature" : "Person 2: reads and approves", mine.length ? mine.map(p => signerLine(p.kind, p.share, true)) : empty("no share here yet")),
    el("div", "maparrow", "⇄"),
    mapBox("mid", "Public relays", "pass on encrypted notes; cannot read them", relays),
    el("div", "maparrow", "⇄"),
    mapBox("them", "The other window", host ? "Person 2: reads and approves" : "Person 1: asks for the signature", theirs));
}

function renderFlow() {
  const box = $("far-steps");
  if (!box) return;
  box.hidden = !far?.flow;
  box.textContent = "";
  for (const s of far?.flow ?? []) {
    const mark = { todo: "", now: " ← now", done: " ✓", fail: ` ✗ ${s.why ?? ""}` }[s.state];
    box.append(el("li", s.state, s.text + mark));
  }
}

function renderWire() {
  const box = $("far-wire-box");
  if (!box) return;
  box.hidden = !far;
  $("far-wire-n").textContent = String(far?.wire.length ?? 0);
  const body = $("far-wire");
  body.textContent = "";
  for (const w of far?.wire ?? []) {
    const tr = el("tr", w.dir);
    tr.append(el("td", "", w.at), el("td", "", w.dir === "out" ? "sent →" : "← received"), el("td", "", w.words), el("td", "note", `${w.bytes} unreadable bytes`));
    body.append(tr);
  }
}

function renderFar() {
  const host = $("far-host"), guest = $("far-guest");
  if (!host) return;
  const n = far?.session?.connected ?? 0;
  document.title = (far ? (far.role === "host" ? "① Asking · " : "② Approving · ") : "") + TITLE;
  guest.hidden = far?.role !== "guest";
  host.hidden = far?.role === "guest";
  $("b-invite").hidden = !!far;
  $("b-invite").disabled = busy;
  $("far-link").hidden = far?.role !== "host";
  $("b-hangup").hidden = far?.role !== "host";
  renderMap(); renderFlow(); renderWire();
  if (far?.role === "host") {
    $("far-url").value = `${location.origin}${location.pathname}#join=${far.secret}`;
    $("far-state").textContent = far.peer ? `The other person is connected. Their signer is listed in step 1 as "${label(far.peer)}"; in step 3, tick it and yours, then sign.`
      : "Waiting for the other person to open the link in their own browser.";
    const same = far.peer?.share && here().some(p => p.share === far.peer.share);
    $("far-hclash").hidden = !same;
    $("far-hclash").textContent = same ? `The other window answers with share ${far.peer.share}, which this window holds too. Two different shares are needed: in the other window, pick another share under "Answer with". If it is the same board, remove it from one of the two windows (step 1).` : "";
  } else { $("far-state").textContent = ""; $("far-hclash").hidden = true; }
  if (far?.role !== "guest") return;
  $("far-gstate").textContent = !n ? "Connecting to the relays…" : far.welcomed ? "Connected to the other person's page. Keep this page open; requests show up here."
    : "Waiting for the other person's page.";
  const pick = $("far-party"), was = pick.value, holders = here().filter(p => p.share);
  pick.textContent = "";
  for (const p of holders) { const o = el("option", "", label(p)); o.value = p.name; pick.append(o); }
  if (holders.some(p => p.name === was)) pick.value = was;
  $("far-none").hidden = holders.length > 0;
  const clash = far.hostHere.filter(h => h.kind === "board" && here().some(p => p.kind === "board" && p.share === h.share)).map(h => h.share);
  $("far-clash").hidden = !clash.length;
  $("far-clash").textContent = clash.length ? `The board with share ${clash.join(" and ")} is open in this window and in the other window. A board can serve only one window: click "Remove from this window" on it in step 1, here or there.` : "";
  const now = guestParty();
  if (far.saidAs !== `${now?.kind}${now?.share}`) hello();   // what answers here changed: tell the other page
  const ask = $("far-ask"), a = far.asking;
  ask.hidden = !a;
  if (a) {
    $("far-what").textContent = `Request to sign ${a.view.title} with ${label(a.party)}`;
    const dl = $("far-lines");
    dl.textContent = "";
    for (const [k, v] of a.view.lines) dl.append(el("dt", "", k), el("dd", "mono", v));
    $("far-warn").hidden = !a.view.warn;
    $("far-warn").textContent = a.view.warn ?? "";
    $("b-approve").disabled = busy;
    $("b-refuse").disabled = busy;
  }
}

// ---------------------------------------------------------------- Bitcoin test network
// Two public services with the same interface (Esplora). The second is tried when the first can't be
// reached at all; an answer, even "no", is never second-guessed with the other one.
const SERVICES = [
  { name: "mempool.space", nets: ["signet", "testnet4"] },
  { name: "blockstream.info", nets: ["signet"] },
];
let service = SERVICES[0];
const API = () => `https://${service.name}/${$("net").value}`;
async function reach(path, options) {
  const net = $("net").value, order = [service, ...SERVICES.filter(s => s !== service)].filter(s => s.nets.includes(net));
  let last;
  for (const s of order) {
    try {
      const r = await fetch(`https://${s.name}/${net}${path}`, { ...options, signal: AbortSignal.timeout(10000) });
      if (s !== service) log(`bitcoin: ${service.name} could not be reached; using ${s.name}`);
      service = s;
      return r;
    } catch (e) { last = e; }
  }
  throw new Error(`could not reach ${order.map(s => s.name).join(" or ")} (${last?.message ?? "no service for this network"}). Check this computer's internet connection`);
}
// Satoshi per virtual byte: what the service suggests plus one, kept between 2 and 25 (a test
// network's own estimates can be absurd).
async function feeRate() {
  let rate = 1;
  try {
    if (service.name === "mempool.space") rate = Number((await (await reach("/api/v1/fees/recommended")).json()).fastestFee);
    else { const e = await (await reach("/api/fee-estimates")).json(); rate = Number(e["6"] ?? e["4"] ?? e["2"]); }
  } catch (e) { log(`bitcoin: no fee estimate (${e.message}); using the lowest`); }
  return BigInt(Math.min(25, Math.max(2, Math.ceil(rate || 1) + 1)));
}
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
  $("nostr-npub").textContent = xonly ? bech32("npub", xonly) : "create a key first";
  $("b-nostr").disabled = busy || !xonly;
}

async function coins() {
  const r = await reach(`/api/address/${btc.address}/utxo`);
  if (!r.ok) throw new Error(`${service.name} answered ${r.status}`);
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
  const viaFar = pair.some(p => p.kind === "remote");
  if (viaFar) flowStart(); else if (far) { far.flow = null; renderFlow(); }
  try {
    const list = await coins();
    if (!list.length) throw new Error("this address has no coins yet: get some from the faucet, wait a few seconds and try again");
    const coin = list.reduce((a, u) => (u.value > a.value ? u : a));
    const rate = await feeRate();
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
    // what a signer in another place is shown: the transaction itself, so their page works out the hash again
    const about = { btc: { net: $("net").value, tx: hex(serialize(tx, false)), index: 0, spent: [{ value: String(coin.value), script: hex(script) }] } };
    const signature = await sign(pair[0], pair[1], sighash, turn, true, about);
    if (!(await bip340Verify(btc.q, sighash, signature))) {
      throw new Error("the signature is not one for this address. Boards need firmware 0.10.0 for Bitcoin; nothing was sent");
    }
    if (viaFar) { flowSet(3, "done"); flowSet(4, "done"); }
    tx.inputs[0].witness = [signature];
    const id = await txid(tx);
    const sent = await reach("/api/tx", { method: "POST", body: hex(serialize(tx)) });
    const reply = (await sent.text()).trim();
    if (!sent.ok) throw new Error(`the network refused the transaction: ${reply}`);
    if (reply !== id) throw new Error(`the network reports another transaction id (${reply}) than this page computed (${id})`);
    const box = $("btc-out");
    box.textContent = "";
    const link = el("a", "", `${API()}/tx/${id}`);
    link.href = `${API()}/tx/${id}`; link.target = "_blank"; link.rel = "noopener";
    box.append(el("span", "good", `Accepted by the Bitcoin ${$("net").value} network.\nSigned by ${label(pair[0])} and ${label(pair[1])}.\nTransaction: `), link);
    log(`bitcoin ${$("net").value} transaction ${id}`);
    did.btc = true;
  } catch (e) { if (viaFar) flowFail(e.message); out("btc-out", `Not sent: ${e.message}`, "bad"); throw e; }
}

// ---------------------------------------------------------------- changing to a new key
// The parties at this computer make a next key beside the one in use, try it, move the coins to its
// address (signed with the key in use), and only then put it in use, which erases the old shares.
// Every step asks each board's owner. Nothing here needs the old key to leave the boards.
const MOVE_MOST = 8;                            // coins moved in one transaction: each needs a touch per board
let rot = null;                                 // { key, check, q, address } of the next key the parties here agree on
const rotDid = { key: "", tested: false, moved: false };   // what this window saw done with that next key

// The next key of the parties here, if they agree on one. A party that already changed holds it as
// its key in use: that is a change half done, and it can be finished.
function nextHere() {
  const list = here(), waiting = list.filter(p => p.next);
  if (!waiting.length) return null;
  const key = hex(waiting[0].next.key), check = waiting[0].next.check;
  const agreed = waiting.every(p => hex(p.next.key) === key && p.next.check === check)
    && list.every(p => p.next || (p.key && hex(p.key) === key && p.check === check));
  return { key, check, agreed, waiting, half: waiting.length < list.length };
}

async function renderRotate() {
  const list = here(), holders = list.filter(p => p.share), n = nextHere();
  const old = list.filter(p => !p.twoKeys);
  if (!n?.agreed) rot = null;
  else if (!rot || rot.key !== n.key) { const q = await taprootOutputKey(unhex(n.key).subarray(1)); rot = { key: n.key, check: n.check, q, address: p2trAddress(q) }; }
  $("rot-key").textContent = rot ? `${rot.key} (${rot.check})` : "none yet";
  $("rot-addr").textContent = rot ? rot.address : "none yet";
  const state = $("rot-state");
  state.className = "note";
  if (far?.role === "guest") state.textContent = "A new key is made where all its parties are: not from this window.";
  else if (holders.length < 2 || holders.length < list.length) state.textContent = "The parties at this computer need a shared key first (step 2).";
  else if (old.length) state.textContent = `${old.map(label).join(" and ")} can't hold a second key: ${old.length > 1 ? "they need" : "it needs"} firmware 0.14.0.`;
  else if (n && !n.agreed) { state.className = "bad"; state.textContent = "The parties here hold different next keys. Create the next key again (step A)."; }
  else if (n?.half) { state.className = "bad"; state.textContent = `The change is half done: ${n.waiting.map(label).join(" and ")} still ${n.waiting.length > 1 ? "have" : "has"} to change (step D).`; }
  else state.textContent = n ? "A next key is stored beside the key in use. Nothing has changed yet." : "";
  const can = !busy && far?.role !== "guest" && !old.length && holders.length === list.length && list.length >= 2 && list.length <= 3;
  if (rotDid.key !== (rot?.key ?? "")) Object.assign(rotDid, { key: rot?.key ?? "", tested: false, moved: false });
  const marks = { a: !!rot, b: rotDid.tested, c: rotDid.moved, d: false };
  const now = Object.keys(marks).find(k => !marks[k]);
  for (const [k, done] of Object.entries(marks)) {
    const li = $(`rot-${k}`);
    li.classList.toggle("done", done);
    li.classList.toggle("now", can && k === now);
  }
  $("b-rot-new").disabled = !can || !!n?.half;
  $("b-rot-test").disabled = !can || !rot || !!n?.half;
  $("b-rot-move").disabled = !can || !rot || !btc || !!n?.half;
  $("b-rot-use").disabled = !can || !rot;
}

// The two parties ticked in step 3, which must both be at this computer for these steps.
function tickedHere() {
  const names = [...$("signers").querySelectorAll("input:checked")].map(i => i.value);
  const pair = here().filter(p => names.includes(p.name));
  if (pair.length !== 2) throw new Error("tick exactly two parties in step 3, both at this computer");
  return pair;
}

async function rotNew() {
  const list = here();
  if (list.some(p => p.next) && !confirm("These parties already hold a next key. This puts another in its place. The key in use is not touched. Go on?")) return;
  out("rot-out", "Working…");
  try {
    const { key, check } = await keygen(list, turn, true);
    out("rot-out", `A next key was created between ${list.length} parties and stored beside the key in use.\nPublic key ${key}\nAll parties report the same ${check}.\nNothing has changed yet: the key in use still signs.`, "good");
    log(`next key ${key}, ${check}`);
  } catch (e) { out("rot-out", `No next key was created: ${e.message}`, "bad"); throw e; }
}

async function rotTest() {
  out("rot-out", "Working…");
  try {
    const pair = tickedHere(), text = "A test of the next key", message = utf8(text);
    const signature = await sign(pair[0], pair[1], message, turn, false, { text }, true);
    const ok = await bip340Verify(unhex(rot.key).subarray(1), message, signature);
    const other = await bip340Verify(pair[0].key.subarray(1), message, signature);
    if (!ok || other) throw new Error("the signature is not one of the next key");
    out("rot-out", `The next key signs. Signed by ${label(pair[0])} and ${label(pair[1])} with their shares of it.\nSignature: ${hex(signature)}\nChecked by this page with separate arithmetic: VALID for the next key, and not for the key in use.`, "good");
    log(`next key test signature ${hex(signature)} valid`);
    rotDid.tested = true;
  } catch (e) { out("rot-out", `The test did not pass: ${e.message}`, "bad"); throw e; }
}

// One transaction that spends the coins of the key in use and pays the next key's address. Each
// coin is its own signature, so each board is touched once per coin.
export async function moveTx(list, fromScript, toScript, rate) {
  const picked = [...list].sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0)).slice(0, MOVE_MOST);
  const tx = {
    version: 2, locktime: 0,
    inputs: picked.map(c => ({ txid: c.txid, vout: c.vout, sequence: 0xfffffffd, witness: [new Uint8Array(64)] })),
    outputs: [{ value: 0n, script: toScript }],
  };
  const total = picked.reduce((a, c) => a + c.value, 0n), fee = BigInt(vsize(tx)) * rate;
  if (total < fee + DUST) throw new Error(`the coins (${total} satoshi) are too small to pay the fee (${fee})`);
  tx.outputs[0].value = total - fee;
  return { tx, total, fee, spent: picked.map(c => ({ value: c.value, script: fromScript })), left: list.length - picked.length };
}

async function rotMove() {
  out("rot-out", "Looking for coins…");
  try {
    const pair = tickedHere();
    const list = await coins();
    if (!list.length) throw new Error("the address of the key in use has no coins: there is nothing to move");
    const { tx, total, fee, spent, left } = await moveTx(list, p2trScript(btc.q), p2trScript(rot.q), await feeRate());
    const net = $("net").value, n = tx.inputs.length;
    for (let i = 0; i < n; i++) {
      const sighash = await taprootSighash(tx, i, spent);
      out("rot-out", `Moving ${total} satoshi in ${n} coin${n > 1 ? "s" : ""} to ${rot.address}, fee ${fee}.\nSigning coin ${i + 1} of ${n}: each board asks for a touch…`);
      const about = { btc: { net, tx: hex(serialize(tx, false)), index: i, spent: spent.map(c => ({ value: String(c.value), script: hex(c.script) })) } };
      const signature = await sign(pair[0], pair[1], sighash, turn, true, about);
      if (!(await bip340Verify(btc.q, sighash, signature))) throw new Error("a signature is not one for the old address; nothing was sent");
      tx.inputs[i].witness = [signature];
    }
    const id = await txid(tx);
    const sent = await reach("/api/tx", { method: "POST", body: hex(serialize(tx)) });
    const reply = (await sent.text()).trim();
    if (!sent.ok) throw new Error(`the network refused the transaction: ${reply}`);
    if (reply !== id) throw new Error(`the network reports another transaction id (${reply}) than this page computed (${id})`);
    const box = $("rot-out");
    box.textContent = "";
    const link = el("a", "", `${API()}/tx/${id}`);
    link.href = `${API()}/tx/${id}`; link.target = "_blank"; link.rel = "noopener";
    box.append(el("span", "good", `Accepted by the Bitcoin ${net} network: ${total - fee} satoshi now belong to the next key's address.\nSigned by ${label(pair[0])} and ${label(pair[1])} with the key in use.${left ? `\n${left} more coin${left > 1 ? "s are" : " is"} still at the old address: run this step again.` : ""}\nTransaction: `), link);
    log(`bitcoin ${net}: moved ${total - fee} satoshi to the next key, transaction ${id}`);
    rotDid.moved = !left;
  } catch (e) { out("rot-out", `Not moved: ${e.message}`, "bad"); throw e; }
}

async function rotUse() {
  const n = nextHere();
  if (!n?.agreed) return;
  let left = "This page could not check whether the old address still holds coins.";
  if (btc && !n.half) {
    try { const list = await coins(); left = list.length ? `THE OLD ADDRESS STILL HOLDS ${list.reduce((a, u) => a + u.value, 0n)} SATOSHI. They will be lost.` : "The old address holds no coins on this network."; }
    catch (e) { /* said above */ }
  } else if (n.half) left = "The change is half done; this finishes it.";
  if (!confirm(`${left}\n\nEvery party here now erases its share of the key in use, for good, and uses the next key instead. Coins on any network and the Nostr account of the old key are lost with it.\n\nGo on?`)) return;
  out("rot-out", "Working…");
  const done = [];
  try {
    for (const p of n.waiting) { await useNext(p, turn); done.push(label(p)); }
    out("rot-out", `The new key is in use. Each party erased its share of the old key.\nPublic key ${n.key}\nSetup check ${n.check}`, "good");
    log(`changed to key ${n.key}`);
    did.rot = true;
  } catch (e) {
    out("rot-out", `${done.length ? `Changed: ${done.join(", ")}. Then it stopped` : "Nothing was changed"}: ${e.message}${done.length ? "\nThe others still hold both keys. Run this step again to finish." : ""}`, "bad");
    throw e;
  }
}

// ---------------------------------------------------------------- a public note (Nostr)
// The shared key is also a Nostr account: its x-only public key is the account, and a note is an
// event whose id two shares sign. Signed for the key itself, not for its Taproot output key, so a
// signature made here is no signature for the Bitcoin address of step 4, and the other way round.
async function postNote() {
  const names = [...$("signers").querySelectorAll("input:checked")].map(i => i.value);
  const pair = everyone().filter(p => names.includes(p.name));
  if (pair.length !== 2) { out("nostr-out", "Pick exactly two parties in step 3.", "bad"); return; }
  if (hex(pair[0].key) !== hex(pair[1].key) || pair[0].check !== pair[1].check) { out("nostr-out", "These two do not hold shares of the same key.", "bad"); return; }
  const content = $("nostr-text").value.trim();
  if (!content) { out("nostr-out", "Type a note to post.", "bad"); return; }
  out("nostr-out", "Working…");
  const viaFar = pair.some(p => p.kind === "remote");
  if (viaFar) flowStart(); else if (far) { far.flow = null; renderFlow(); }
  try {
    const account = pair[0].key.subarray(1), created_at = Math.floor(Date.now() / 1000);
    const id = await eventId(hex(account), created_at, 1, [], content);
    const signature = await sign(pair[0], pair[1], id, turn, false, { nostr: { created_at, content } });
    if (!(await bip340Verify(account, id, signature))) throw new Error("the signature is not one for this account; nothing was posted");
    if (viaFar) { flowSet(3, "done"); flowSet(4, "done"); }
    const ev = { id: hex(id), pubkey: hex(account), created_at, kind: 1, tags: [], content, sig: hex(signature) };
    out("nostr-out", "Signed. Giving the note to the relays…");
    const took = await publish(ev, RELAYS);
    for (const r of took) log(`note: ${r.url.replace("wss://", "")} ${r.ok ? "took it" : "did not take it (" + r.why + ")"}`);
    if (!took.some(r => r.ok)) throw new Error(`no relay took the note (${took.map(r => r.why).join("; ")})`);
    const box = $("nostr-out"), where = `https://njump.me/${bech32("note", id)}`;
    box.textContent = "";
    const link = el("a", "", where);
    link.href = where; link.target = "_blank"; link.rel = "noopener";
    box.append(el("span", "good", `Posted. Signed by ${label(pair[0])} and ${label(pair[1])}; taken by ${took.filter(r => r.ok).map(r => r.url.replace("wss://", "")).join(" and ")}.\nNote id ${hex(id)}\nRead it: `), link);
    log(`nostr note ${hex(id)} posted as ${bech32("npub", account)}`);
    did.note = true;
  } catch (e) { if (viaFar) flowFail(e.message); out("nostr-out", `Not posted: ${e.message}`, "bad"); throw e; }
}

// The demo runs in a moment; then the page plays what happened back as four scenes, slowly enough
// to follow. Every tick and cross on the stage is a result of that run, not a recording.
const SCENES = [
  { title: "Make the key", start: "Each of the three makes a secret piece of its own, and they swap sealed messages. Nobody ever holds the whole key.", end: "Three shares exist. The whole key never did." },
  { title: "Two sign", start: "Two of them sign a message together. Each uses only its own share, after its owner approves.", end: "Any two shares make a valid signature, and it looks like any ordinary one." },
  { title: "One can't", start: "What if one share is stolen, or a board is asked behind its owner's back?", end: "One share alone can do nothing." },
  { title: "Change the key", start: "A key that has been in use for long can be replaced. The three make a next key beside the old one.", end: "A fresh key replaced the old one. Neither was ever in one place." },
];
const CAST = ["Board 1", "Board 2", "This browser"];
const BAD_LINE = /NOT VALID|NOT HELD|ACCEPTED|SIGNED \(wrong\)|: NO\.|FAILED|stopped/;
let demoRun = 0, demoAuto = false;

async function runDemo() {
  const events = [], lines = { 1: [], 2: [], 3: [], 4: [] };
  let scene = 1;
  try { await demo(line => lines[scene].push(line), ev => { scene = ev.scene; events.push(ev); }); }
  catch (e) { lines[scene].push(`The demo stopped: ${e.message}`); events.push({ scene, kind: "stopped", ok: false, why: e.message }); playDemo(events, lines); throw e; }
  playDemo(events, lines);                      // not waited for: the page is free again while it plays
}

const SVG = "http://www.w3.org/2000/svg";
function sv(name, attrs = {}, text) {
  const e = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
}

// The picture: two boards and a browser window, each with room for two shares; under them the
// thing being signed, and a wire from each signer to it.
function drawStage(svg) {
  svg.textContent = "";
  const xs = [35, 275, 515], top = 34, actors = [];
  for (let n = 0; n < 3; n++) {
    const outer = sv("g", { transform: `translate(${xs[n]},${top})` }), g = sv("g", { class: "dev" });
    if (n < 2) {
      g.append(sv("rect", { class: "usb", x: -9, y: 38, width: 20, height: 24, rx: 3 }), sv("rect", { class: "pcb", width: 170, height: 100, rx: 10 }));
      for (let k = 0; k < 9; k++) g.append(sv("circle", { class: "pin", cx: 17 + k * 17, cy: 9, r: 2.6 }));
      g.append(sv("rect", { class: "soc", x: 18, y: 26, width: 50, height: 38, rx: 4 }), sv("text", { class: "soc-t", x: 43, y: 49 }, "chip"),
        sv("circle", { class: "pad", cx: 26, cy: 84, r: 7 }), sv("text", { class: "pad-t", x: 38, y: 88 }, "touch"));
    } else {
      g.append(sv("rect", { class: "win", width: 170, height: 100, rx: 10 }), sv("line", { class: "winbar", x1: 0, y1: 20, x2: 170, y2: 20 }));
      for (let k = 0; k < 3; k++) g.append(sv("circle", { class: "windot", cx: 13 + k * 12, cy: 10, r: 3 }));
      g.append(sv("text", { class: "soc-t win-t", x: 43, y: 62 }, "page"));
    }
    const slots = [28, 60].map(y => { const s = sv("g", { transform: `translate(84,${y})` }); g.append(s); return s; });
    const state = sv("text", { class: "dev-state", x: 85, y: 122 });
    outer.append(sv("text", { class: "dev-name", x: 85, y: -12 }, CAST[n]), g, state);
    svg.append(outer);
    const wire = sv("line", { class: "wire", x1: xs[n] + 85, y1: top + 132, x2: [300, 360, 420][n], y2: 198 });
    svg.append(wire);
    actors.push({ g, slots, state, wire });
  }
  const doc = sv("g", { class: "doc" }), title = sv("text", { class: "doc-title", x: 360, y: 222 }), status = sv("text", { class: "doc-state", x: 360, y: 244 });
  doc.append(sv("rect", { x: 230, y: 198, width: 260, height: 58, rx: 10 }), title, status);
  svg.append(doc);
  return { actors, doc, title, status };
}

function piece(slot, cls, text) {
  slot.textContent = "";
  const g = sv("g", { class: `piece ${cls} pop` });
  g.append(sv("rect", { width: 74, height: 24, rx: 12 }), sv("text", { x: 37, y: 16 }, text));
  slot.append(g);
  return g;
}

async function playDemo(events, lines) {
  const run = ++demoRun, sleep = ms => new Promise(r => setTimeout(r, ms));
  const stage = $("demo-stage"), outcome = $("demo-outcome"), caption = $("demo-caption");
  const list = $("demo-lines"), next = $("b-demo-next"), auto = $("b-demo-auto"), tabs = [...$("demo-scenes").children];
  stage.hidden = false;
  const { actors, doc, title, status } = drawStage($("demo-pic"));
  const setAuto = on => { demoAuto = on; auto.textContent = on ? "Pause" : "Play all four"; auto.classList.toggle("on", on); };
  auto.onclick = () => setAuto(!demoAuto);
  setAuto(demoAuto);
  // who is taking part right now, and what the thing in the middle says
  const active = (ids, word = "", bad = false) => actors.forEach((a, i) => {
    const on = ids.includes(i);
    a.g.setAttribute("class", `dev${on ? (bad ? " refused" : " on") : ""}`);
    a.wire.setAttribute("class", `wire${on ? (bad ? " bad" : " on") : ""}`);
    a.state.textContent = on ? word : "";
    a.state.setAttribute("class", `dev-state${bad ? " no" : ""}`);
  });
  const paper = (what, says, cls = "") => { title.textContent = what; status.textContent = says; doc.setAttribute("class", `doc ${cls}`); };
  const result = (text, ok) => outcome.append(el("div", ok ? "res yes" : "res no", text));
  const act = async ev => {
    if (ev.kind === "key") {
      active([0, 1, 2], "swapping sealed messages");
      await sleep(1400);
      for (let i = 0; i < 3; i++) { active([i], "has its share"); piece(actors[i].slots[0], `s${i + 1}`, `share ${i + 1}`); await sleep(800); }
      active([]);
      paper("The whole key", "was never put together", "ghost");
      result(`All three know the key's public half (${ev.key.slice(0, 12)}…), which is safe to show anyone.`, true);
      await sleep(900);
      result("All three saw the same setup, so nobody slipped in a different key.", true);
    } else if (ev.kind === "pair") {
      paper("A message", "waiting for two signers");
      active([ev.a, ev.b], "owner approves");
      await sleep(1100);
      paper("A message", ev.ok ? "signed ✓" : "NOT signed ✗", ev.ok ? "yes" : "no");
      result(`${CAST[ev.a]} and ${CAST[ev.b]} signed together. The signature was checked: ${ev.ok ? "valid" : "NOT VALID"}.`, ev.ok);
      await sleep(1300);
      active([]);
    } else if (ev.kind === "address") {
      const changed = events.some(e => e.kind === "pair" && e.changed);
      paper("The message, one letter changed", changed ? "still accepted ✗" : "signature no longer fits ✓", changed ? "no" : "yes");
      result(`Change one letter of the message, and the signature ${changed ? "STILL FITS (wrong)" : "no longer fits"}.`, !changed);
      await sleep(1500);
      active([0, 2], "owner approves");
      paper("A Bitcoin payment", ev.ok ? "signed ✓" : "NOT signed ✗", ev.ok ? "yes" : "no");
      result(`The same key is also a Bitcoin address (${ev.address.slice(0, 12)}…): two shares sign a payment from it.`, ev.ok);
      await sleep(1200);
      active([]);
    } else if (ev.kind === "alone") {
      paper("A message", "one signer only");
      active([0], "tries alone");
      await sleep(1200);
      active([0], "one share is not enough", true);
      paper("A message", ev.ok ? "not signed ✗" : "SIGNED (wrong)", "no");
      result(`Board 1 tries to sign alone: ${ev.ok ? "refused" : "ACCEPTED (wrong)"}.`, ev.ok);
      await sleep(1600);
    } else if (ev.kind === "unasked") {
      paper("A message", "sent to Board 2 behind its owner's back");
      active([1], "nobody touched it");
      await sleep(1200);
      active([1], "owner did not approve", true);
      paper("A message", ev.ok ? "not signed ✗" : "SIGNED (wrong)", "no");
      result(`Board 2 is asked to sign, but its owner did not approve: ${ev.ok ? "refused" : "SIGNED (wrong)"}.`, ev.ok);
      await sleep(1600);
    } else if (ev.kind === "next") {
      paper("The next key", "being made, beside the old one");
      active([0, 1, 2], "swapping sealed messages");
      await sleep(1200);
      for (let i = 0; i < 3; i++) { active([i], "holds two shares"); piece(actors[i].slots[1], "nextpiece", "next share"); await sleep(800); }
      active([]);
      result(`Each of the three now holds two shares: one of the old key, one of the next key.${ev.ok ? "" : " NOT ALL DO."}`, ev.ok);
    } else if (ev.kind === "both") {
      await sleep(700);
      active([0, 1, 2], "owner approves");
      paper("Two test messages", ev.ok ? "each key signs for itself only ✓" : "MIXED UP ✗", ev.ok ? "yes" : "no");
      result(`The old key and the next key both sign, and neither can sign for the other${ev.ok ? "." : ": NO."}`, ev.ok);
      await sleep(1500);
    } else if (ev.kind === "switch") {
      active([0, 1, 2], "erases the old share");
      for (const a of actors) a.slots[0].firstChild?.setAttribute("class", "piece gone");
      await sleep(1300);
      actors.forEach((a, i) => { a.slots[1].textContent = ""; piece(a.slots[0], `s${i + 1} fresh`, "new share"); });
      active([]);
      paper("The new key", ev.ok ? "in use ✓" : "NOT in use ✗", ev.ok ? "yes" : "no");
      result(`The next key is now the key in use, and the old shares are erased${ev.ok ? "." : ": NO."}`, ev.ok);
    } else if (ev.kind === "stopped") result(`The demo stopped: ${ev.why}`, false);
    await sleep(600);
  };
  for (let s = 1; s <= 4; s++) {
    const mine = events.filter(e => e.scene === s), info = SCENES[s - 1];
    if (!mine.length) break;
    tabs.forEach((t, i) => { t.className = i < s - 1 ? "done" : i === s - 1 ? "now" : ""; });
    outcome.textContent = "";
    active([]);
    paper(s === 1 ? "The whole key" : s === 4 ? "The next key" : "A message", s === 1 ? "does not exist yet" : "", s === 1 ? "ghost" : "");
    caption.className = "stage-caption";
    caption.textContent = info.start;
    list.textContent = "";
    for (const line of lines[s]) list.append(el("li", BAD_LINE.test(line) ? "no" : "yes", line));
    next.disabled = true;
    next.textContent = "Playing…";
    await sleep(1600);
    for (const ev of mine) { await act(ev); if (run !== demoRun) return; }
    const fine = mine.every(e => e.ok !== false);
    caption.className = `stage-caption ${fine ? "yes" : "no"}`;
    caption.textContent = fine ? info.end : "A check failed here. See the details.";
    tabs[s - 1].className = fine ? "done" : "fail";
    if (s === 4 || !fine) break;
    next.disabled = false;
    next.textContent = `Next: ${SCENES[s].title}`;
    const since = Date.now();
    await new Promise(go => {
      const t = setInterval(() => { if (run !== demoRun || (demoAuto && Date.now() - since > 2600)) { clearInterval(t); go(); } }, 200);
      next.onclick = () => { clearInterval(t); go(); };
    });
    if (run !== demoRun) return;
  }
  const end = events.find(e => e.kind === "end");
  if (end) result(end.ok ? "All checks passed." : "A CHECK FAILED.", end.ok);
  outcome.lastChild?.classList.add("total");
  setAuto(false);
  next.disabled = false;
  next.textContent = "Run it again";
  next.onclick = () => $("b-demo").click();
}

// ---------------------------------------------------------------- the firmware file check
// The same check as the Workbench: each file is fingerprinted (SHA-256) in the browser and lands in
// its slot by content, whatever it is called. A file of another project, or an unknown one, is
// listed underneath and never fills a slot.
const LOADER = "395fabaad8d83f76bf9c98c11da07a3bdff8529fc685265268560d61e6758fd7";
// Two builds are published: one for a board with a display wired to it, one for a board without.
// The check takes the files of either, and never a mix of the two. The builds before 0.14.0 are
// still known, so an older download is named for what it is.
export const BUILDS = [
  { label: "Seedless Remote MPC signer 0.14.0 (for a board with a display)", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "4495bcac0eb960898e1ba20597f73d38f12d9813cab43de625b8fbac34de4aa9",
    "apps.uf2": "c8919ee13ba0c03e8a870282355e65538a23303778163a051ca1199f424e9a4a" } },
  { label: "Seedless Remote MPC signer 0.14.0 (for a board without a display)", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "2ec6cd0bdab30cd4e719335a7cbfbf06e5b9c956c4dfa0f2f0310410e1842ed6",
    "apps.uf2": "d9c1399facb316fc4300fc4434edef0cd589c8ca7687da4cacb37dde501d35a7" } },
  { label: "Seedless Remote MPC signer 0.11.0 (for a board with a display)", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "c12f1c40035278db9902dc15e250f43623ac316f1d150889018da41176805cef",
    "apps.uf2": "7c14a65c531036781536bfcf13e4734c7365afeaea58de39fa9ef449a13ba79c" } },
  { label: "Seedless Remote MPC signer 0.10.0 (for a board without a display)", files: {
    "loader.uf2": LOADER,
    "xous.uf2": "a39587fb905dbcacf3a061698b9d668bf057f16cc5cec7d81f5c4fab8c5d4b2f",
    "apps.uf2": "ae6d6765665bd5eda54b4b33fee7834a20a682c7dae5964a6685a391cec021ac" } },
];
export const FIRMWARE = BUILDS[0];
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
  const build = BUILDS[box.fw.build ?? 0], known = box.fw.build !== undefined;
  const slots = box.querySelector(".slots");
  slots.textContent = "";
  ORDER.forEach((name, i) => {
    const got = box.fw.slots[name];
    const slot = el("div", `slot${got ? " ok" : ""}`);
    slot.append(el("span", "slot-n", got ? "✓" : String(i + 1)), el("b", "", name),
      el("span", "slot-s", got ? `${got.file} · ${(got.size / 1024).toFixed(0)} KB` : "waiting"),
      el("span", "slot-h mono", known || name === "loader.uf2" ? `${build.files[name].slice(0, 12)}…` : "either build"));
    slot.title = known || name === "loader.uf2" ? `Published fingerprint (SHA-256): ${build.files[name]}` : "The published file of either build";
    slots.append(slot);
  });
  const done = ORDER.filter(n => box.fw.slots[n]).length;
  box.querySelector(".fwbar > div").style.width = `${done / 3 * 100}%`;
  box.classList.toggle("ready", done === 3);
  const msg = box.querySelector(".fwmsg");
  msg.textContent = box.fw.busy ? "Reading the files…"
    : done === 3 ? `All three files are the published ones of ${build.label}. Copy them to the BAOCHIP drive in this order: loader, xous, apps.`
    : done ? `${done} of 3 checked${known ? " (" + build.label + ")" : ""}. Still needed: ${ORDER.filter(n => !box.fw.slots[n]).join(", ")}.`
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
    const here = ORDER.find(n => BUILDS.some(b => b.files[n] === hash));
    const from = here === "loader.uf2" ? box.fw.build : BUILDS.findIndex(b => b.files[here] === hash);
    if (here && box.fw.build !== undefined && from !== box.fw.build) {
      box.fw.strays.push(`✗ ${f.name} is the published ${here} of another build, ${BUILDS[from].label}. Don't mix builds: start over with the three files of one.`);
    } else if (here) {
      box.fw.slots[here] = { file: f.name, size: f.size };
      if (from !== undefined) box.fw.build = from;
    } else box.fw.strays.push(OTHER_FIRMWARE[hash] ? `✗ ${f.name} belongs to the ${OTHER_FIRMWARE[hash]}, not to this project. Don't mix them.`
      : `✗ ${f.name} is not one of the published files (its fingerprint starts ${hash.slice(0, 12)}…). Don't install it.`);
  }
  box.fw.busy = false; fwDraw(box);
  log(`file check (${box.fw.build === undefined ? "either build" : BUILDS[box.fw.build].label}): ${ORDER.filter(n => box.fw.slots[n]).length} of 3 files in place, ${box.fw.strays.length} rejected`);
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
  } else log("this browser has no WebHID: boards need Chrome or Edge on a computer. The demo at the top works anywhere.");
  $("b-add").onclick = guard(addBoard);
  $("b-refresh").onclick = guard(async () => {});
  $("b-keygen").onclick = guard(createKey);
  $("b-sign").onclick = guard(signMessage);
  $("b-demo").onclick = guard(runDemo);
  $("b-btc-check").onclick = guard(async () => { try { await coins(); out("btc-out", ""); } catch (e) { out("btc-out", `Could not check: ${e.message}`, "bad"); throw e; } });
  $("b-btc-send").onclick = guard(sendBitcoin);
  $("b-nostr").onclick = guard(postNote);
  $("b-rot-new").onclick = guard(rotNew);
  $("b-rot-test").onclick = guard(rotTest);
  $("b-rot-move").onclick = guard(rotMove);
  $("b-rot-use").onclick = guard(rotUse);
  $("net").onchange = () => { $("btc-coins").textContent = "not checked yet"; render(); };
  $("b-invite").onclick = () => invite().catch(e => log(`remote: ${e.message}`));
  $("b-hangup").onclick = hangUp;
  $("b-copy").onclick = () => navigator.clipboard.writeText($("far-url").value).then(() => log("invite link copied"), () => { $("far-url").select(); log("select the link and copy it"); });
  $("b-approve").onclick = guard(approveFar);
  $("b-refuse").onclick = () => refuseFar().then(render);
  $("far-party").onchange = () => { if (far?.role === "guest") hello(); };
  // A link to a folded part of the page opens it.
  document.addEventListener("click", e => {
    const a = e.target.closest?.('a[href^="#"]'), target = a && document.getElementById(a.getAttribute("href").slice(1));
    const fold = target?.matches("details") ? target : target?.querySelector(":scope > details");
    if (fold) fold.open = true;
  });
  await refresh();
  // An invite link opened in a tab that already shows this page only changes the part after "#",
  // which does not load the page again by itself.
  window.addEventListener("hashchange", () => {
    const m = /^#join=([0-9a-f]{64})$/.exec(location.hash);
    if (m && far?.secret !== m[1]) location.reload();
  });
  const invited = /^#join=([0-9a-f]{64})$/.exec(location.hash);
  if (invited) await join(invited[1]).catch(e => log(`remote: ${e.message}`));
}

if (typeof document !== "undefined" && document.getElementById("parties")) {
  start().catch(e => { log(`could not start: ${e.message}`); setState("none", "Not started"); });
}
