// A small Nostr relay client, only what remote signing needs: two pages that share an invite link
// exchange short encrypted notes through public relays.
//
// What a relay is trusted with: nothing. It can read no note (AES-256-GCM, key from the invite link),
// and it cannot make one. It can delay or drop notes, and it sees the network address of each side.
// Each page signs its events with a throwaway key made for this one session; that key guards no
// money and is not a share of anything.

import { hex, unhex, utf8, sha256, concat, taggedHash, big, bytes32, mod, mul, G, N } from "./secp.js";

// Two relays that take notes from a new key without an account. (relay.damus.io was tried and bans
// a page that sends a note every few seconds.)
export const RELAYS = ["wss://nos.lol", "wss://relay.primal.net"];
// An "ephemeral" kind (NIP-01: 20000-29999): relays pass these on to whoever listens and keep no copy.
export const KIND = 21591;
const MAX_AGE_S = 600;                          // a note older than this is ignored

// ---------------------------------------------------------------- BIP-340 signing, for relay events only
export function schnorrKey(secret = crypto.getRandomValues(new Uint8Array(32))) {
  let d = mod(big(secret), N);
  if (d === 0n) throw new Error("bad key");
  const p = mul(G, d);
  if (p[1] & 1n) d = N - d;
  return { d, pub: bytes32(p[0]) };
}

export async function schnorrSign(key, message, aux = crypto.getRandomValues(new Uint8Array(32))) {
  const t = bytes32(key.d ^ big(await taggedHash("BIP0340/aux", aux)));
  let k = mod(big(await taggedHash("BIP0340/nonce", t, key.pub, message)), N);
  if (k === 0n) throw new Error("bad nonce");
  const r = mul(G, k);
  if (r[1] & 1n) k = N - k;
  const e = mod(big(await taggedHash("BIP0340/challenge", bytes32(r[0]), key.pub, message)), N);
  return concat(bytes32(r[0]), bytes32(mod(k + e * key.d, N)));
}

// The id of an event (NIP-01): the hash its signature is for.
export const eventId = (pubkey, created_at, kind, tags, content) => sha256(utf8(JSON.stringify([0, pubkey, created_at, kind, tags, content])));

// A signed event (NIP-01).
export async function makeEvent(key, kind, tags, content, now = Math.floor(Date.now() / 1000)) {
  const pubkey = hex(key.pub);
  const id = await eventId(pubkey, now, kind, tags, content);
  return { id: hex(id), pubkey, created_at: now, kind, tags, content, sig: hex(await schnorrSign(key, id)) };
}

// ---------------------------------------------------------------- the invite secret and what comes from it
const b64 = b => btoa(String.fromCharCode(...b));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function derive(secret, label, usage) {
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey", "deriveBits"]);
  const params = { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: utf8("dabao-mpc-remote-v1 " + label) };
  if (!usage) return new Uint8Array(await crypto.subtle.deriveBits(params, base, 256));
  return crypto.subtle.deriveKey(params, base, { name: "AES-GCM", length: 256 }, false, usage);
}

export const newSecret = () => hex(crypto.getRandomValues(new Uint8Array(32)));

// ---------------------------------------------------------------- one session over the relays
// role: "host" (asks for signatures) or "guest" (answers). Each direction has its own key, so a
// note can't be turned around and sent back to its writer.
export class Session {
  constructor(secretHex, role, { relays = RELAYS, log = () => {}, onNote = () => {}, onState = () => {}, onWire = () => {}, WS = globalThis.WebSocket } = {}) {
    if (!/^[0-9a-f]{64}$/.test(secretHex)) throw new Error("that is not an invite link of this page");
    Object.assign(this, { secret: unhex(secretHex), role, relays, log, onNote, onState, onWire, WS });
    this.sockets = new Map();                   // url -> WebSocket
    this.seen = new Set();                      // event ids already handled: a note is acted on once
    this.closed = false;
    this.fails = new Map();                     // url -> failed connections in a row
  }

  async open() {
    this.channel = hex(await derive(this.secret, "channel"));
    const other = this.role === "host" ? "guest" : "host";
    this.sendKey = await derive(this.secret, this.role, ["encrypt"]);
    this.readKey = await derive(this.secret, other, ["decrypt"]);
    this.key = schnorrKey();
    for (const url of this.relays) this.#connect(url);
  }

  // Each relay of this session and whether it is connected now.
  status() { return this.relays.map(url => ({ url, open: this.sockets.get(url)?.readyState === 1 })); }

  get connected() { return [...this.sockets.values()].filter(s => s.readyState === 1).length; }

  #connect(url) {
    if (this.closed) return;
    let ws;
    try { ws = new this.WS(url); } catch (e) { this.log(`${url}: ${e.message}`); return; }
    this.sockets.set(url, ws);
    ws.onopen = () => {
      // listen first, then talk: everything for this session, from a little before now (clocks differ)
      ws.send(JSON.stringify(["REQ", "s", { kinds: [KIND], "#p": [this.channel], since: Math.floor(Date.now() / 1000) - 120 }]));
      this.fails.delete(url);
      this.log(`connected to ${url}`);
      this.onState();
    };
    ws.onmessage = m => this.#incoming(url, m.data).catch(e => this.log(`${url}: ${e.message}`));
    ws.onclose = () => {
      if (this.sockets.get(url) !== ws) return;
      this.sockets.delete(url);
      this.onState();
      if (this.closed) return;
      const n = this.fails.get(url) ?? 0;       // say it once, then try again more and more slowly
      if (!n) this.log(`${url} closed; trying again`);
      this.fails.set(url, n + 1);
      setTimeout(() => this.#connect(url), Math.min(60000, 4000 * 2 ** n));
    };
    ws.onerror = () => {};                      // onclose follows
  }

  async #incoming(url, text) {
    let m;
    try { m = JSON.parse(text); } catch (e) { return; }
    if (m[0] === "OK" && m[2] === false) this.log(`${url} refused a note: ${m[3] ?? ""}`);
    if (m[0] === "NOTICE") this.log(`${url} says: ${m[1]}`);
    if (m[0] === "CLOSED") this.log(`${url} stopped listening for us: ${m[2] ?? ""}`);
    if (m[0] !== "EVENT") return;
    const ev = m[2];
    if (!ev || ev.kind !== KIND || typeof ev.content !== "string" || ev.pubkey === hex(this.key.pub)) return;
    if (this.seen.has(ev.id)) return;           // the same note from the second relay
    this.seen.add(ev.id);
    let note;
    try {
      const raw = unb64(ev.content);
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.subarray(0, 12), additionalData: utf8(this.channel) }, this.readKey, raw.subarray(12));
      note = JSON.parse(new TextDecoder().decode(plain));
    } catch (e) { return; }                     // not from the other side of this link: ignore
    if (Math.abs(Date.now() / 1000 - note.at) > MAX_AGE_S) return;
    this.onWire({ dir: "in", note, bytes: JSON.stringify(ev).length });
    this.onNote(note);
  }

  // Send one note to the other side. True if at least one relay took it.
  async send(note) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const body = utf8(JSON.stringify({ ...note, at: Math.floor(Date.now() / 1000) }));
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(this.channel) }, this.sendKey, body));
    const ev = await makeEvent(this.key, KIND, [["p", this.channel]], b64(concat(iv, sealed)));
    let sent = 0;
    for (const ws of this.sockets.values()) if (ws.readyState === 1) { ws.send(JSON.stringify(["EVENT", ev])); sent++; }
    if (sent) this.onWire({ dir: "out", note, bytes: JSON.stringify(ev).length });
    return sent > 0;
  }

  close() {
    this.closed = true;
    for (const ws of this.sockets.values()) try { ws.close(); } catch (e) { /* already closed */ }
    this.sockets.clear();
    this.onState();
  }
}

// ---------------------------------------------------------------- a public note, signed elsewhere
// For a note the shared key signs (the parties make that signature, not this file): the names Nostr
// apps show, and giving the finished event to the relays.

// NIP-19 names: bech32 of 32 bytes, "npub" for an account and "note" for a note.
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
export function bech32(hrp, bytes) {
  const data = [];
  let acc = 0, bits = 0;
  for (const b of bytes) { acc = (acc << 8) | b; bits += 8; while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); } }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of [...[...hrp].map(c => c.charCodeAt(0) >>> 5), 0, ...[...hrp].map(c => c.charCodeAt(0) & 31), ...data, 0, 0, 0, 0, 0, 0]) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  chk ^= 1;
  return hrp + "1" + [...data, ...[0, 1, 2, 3, 4, 5].map(i => (chk >>> (5 * (5 - i))) & 31)].map(d => CHARSET[d]).join("");
}

// One short conversation with one relay: send `first`, give each reply to `on` until it returns
// something other than undefined, or time runs out (then null).
function talk(url, first, on, { WS = globalThis.WebSocket, timeoutMs = 8000 } = {}) {
  return new Promise(resolve => {
    let ws, done = false;
    const end = v => { if (done) return; done = true; clearTimeout(t); try { ws?.close(); } catch (e) { /* closed */ } resolve(v); };
    const t = setTimeout(() => end(null), timeoutMs);
    try { ws = new WS(url); } catch (e) { end(null); return; }
    ws.onopen = () => ws.send(JSON.stringify(first));
    ws.onmessage = m => { let d; try { d = JSON.parse(m.data); } catch (e) { return; } const v = on(d); if (v !== undefined) end(v); };
    ws.onerror = () => end(null);
    ws.onclose = () => end(null);
  });
}

// Give a signed event to every relay. For each: { url, ok, why }.
export function publish(ev, relays = RELAYS, opts) {
  return Promise.all(relays.map(async url => {
    const r = await talk(url, ["EVENT", ev], d => (d[0] === "OK" && d[1] === ev.id ? { ok: d[2] === true, why: d[3] ?? "" } : undefined), opts);
    return { url, ok: !!r?.ok, why: r ? r.why : "no answer" };
  }));
}

// Ask the relays for an event by its id; the first copy found, or null.
export async function fetchEvent(id, relays = RELAYS, opts) {
  for (const url of relays) {
    const ev = await talk(url, ["REQ", "f", { ids: [id] }], d => (d[0] === "EVENT" && d[2]?.id === id ? d[2] : d[0] === "EOSE" ? null : undefined), opts);
    if (ev) return ev;
  }
  return null;
}
