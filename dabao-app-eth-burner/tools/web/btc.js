// Just enough Bitcoin for one Taproot key-path spend (BIP-341, BIP-350): the address of a key, a
// transaction, and the hash the key signs. No secret passes through here; the parties sign the hash.
import { hex, unhex, sha256, concat, taggedHash, big, bytes32, mod, add, mul, liftX, G, N } from "./secp.js";

// ---------------------------------------------------------------- the Taproot output key and its address
// BIP-341 with no script path (as BIP-86 derives it): Q = P + H_TapTweak(x(P))·G, P taken with even y.
export async function taprootOutputKey(xonly) {
  const p = liftX(big(xonly));
  if (!p) throw new Error("not a point on the curve");
  const t = big(await taggedHash("TapTweak", xonly));
  if (t >= N) throw new Error("tweak out of range");
  return bytes32(add(p, mul(G, t))[0]);
}

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

// A witness version 1 address (bech32m). hrp: "bc" mainnet, "tb" testnet and signet.
export function p2trAddress(outputKey, hrp = "tb") {
  const data = [1];
  let acc = 0, bits = 0;
  for (const b of outputKey) { acc = (acc << 8) | b; bits += 8; while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); } }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const expand = [...hrp].map(c => c.charCodeAt(0) >>> 5).concat(0, [...hrp].map(c => c.charCodeAt(0) & 31));
  const pm = polymod([...expand, ...data, 0, 0, 0, 0, 0, 0]) ^ 0x2bc830a3;
  const checksum = [0, 1, 2, 3, 4, 5].map(i => (pm >>> (5 * (5 - i))) & 31);
  return hrp + "1" + [...data, ...checksum].map(d => CHARSET[d]).join("");
}

export const p2trScript = outputKey => concat([0x51, 0x20], outputKey);
// An output that carries a short note and no money.
export function noteScript(bytes) {
  if (bytes.length > 75) throw new Error("the note is longer than 75 bytes");
  return concat([0x6a, bytes.length], bytes);
}

// ---------------------------------------------------------------- transactions
// { version, locktime, inputs: [{ txid (hex, as explorers show it), vout, sequence, witness: [bytes] }],
//   outputs: [{ value (BigInt, satoshi), script }] }
const u32 = n => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
const u64 = v => { v = BigInt(v); const o = []; for (let i = 0; i < 8; i++) { o.push(Number(v & 255n)); v >>= 8n; } return o; };
function compact(n) {
  if (n < 0xfd) return [n];
  if (n < 0x10000) return [0xfd, n & 255, n >> 8];
  throw new Error("too long");
}
const outpoint = i => concat(unhex(i.txid).reverse(), u32(i.vout));
const output = o => concat(u64(o.value), compact(o.script.length), o.script);

export function serialize(tx, withWitness = true) {
  const witness = withWitness && tx.inputs.some(i => i.witness?.length);
  return concat(
    u32(tx.version), witness ? [0, 1] : [],
    compact(tx.inputs.length), ...tx.inputs.map(i => concat(outpoint(i), compact(i.scriptSig?.length ?? 0), i.scriptSig ?? [], u32(i.sequence))),
    compact(tx.outputs.length), ...tx.outputs.map(output),
    ...(witness ? tx.inputs.map(i => concat(compact((i.witness ?? []).length), ...(i.witness ?? []).map(w => concat(compact(w.length), w)))) : []),
    u32(tx.locktime));
}

export function parse(bytes) {
  let p = 0;
  const take = n => bytes.slice(p, p += n);
  const le = n => { let v = 0n; const b = take(n); for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };
  const count = () => { const n = bytes[p++]; if (n < 0xfd) return n; if (n === 0xfd) return Number(le(2)); throw new Error("too long"); };
  const tx = { version: Number(le(4)), inputs: [], outputs: [] };
  const segwit = bytes[p] === 0 && bytes[p + 1] === 1;
  if (segwit) p += 2;
  for (let n = count(); n > 0; n--) {
    const txid = hex(take(32).reverse()), vout = Number(le(4));
    const scriptSig = take(count());
    tx.inputs.push({ txid, vout, scriptSig, sequence: Number(le(4)), witness: [] });
  }
  for (let n = count(); n > 0; n--) { const value = le(8); tx.outputs.push({ value, script: take(count()) }); }
  if (segwit) for (const i of tx.inputs) for (let n = count(); n > 0; n--) i.witness.push(take(count()));
  tx.locktime = Number(le(4));
  return tx;
}

export async function txid(tx) { return hex((await sha256(await sha256(serialize(tx, false)))).reverse()); }

// Virtual size, the unit fees are charged in: witness bytes count a quarter.
export function vsize(tx) {
  const base = serialize(tx, false).length, total = serialize(tx, true).length;
  return Math.ceil((base * 3 + total) / 4);
}

// The hash a Taproot key-path signature commits to (BIP-341 "SigMsg", no annex).
// spent: for every input of the transaction, the output it spends: { value, script }.
export async function taprootSighash(tx, index, spent, hashType = 0) {
  const outType = hashType === 0 ? 1 : hashType & 3, anyoneCanPay = (hashType & 0x80) !== 0;
  const parts = [[0, hashType], u32(tx.version), u32(tx.locktime)];
  if (!anyoneCanPay) {
    parts.push(await sha256(concat(...tx.inputs.map(outpoint))));
    parts.push(await sha256(concat(...spent.map(s => u64(s.value)))));
    parts.push(await sha256(concat(...spent.map(s => concat(compact(s.script.length), s.script)))));
    parts.push(await sha256(concat(...tx.inputs.map(i => u32(i.sequence)))));
  }
  if (outType === 1) parts.push(await sha256(concat(...tx.outputs.map(output))));
  parts.push([0]);                                // key path, no annex
  if (anyoneCanPay) {
    const s = spent[index];
    parts.push(outpoint(tx.inputs[index]), u64(s.value), compact(s.script.length), s.script, u32(tx.inputs[index].sequence));
  } else parts.push(u32(index));
  if (outType === 3) parts.push(await sha256(output(tx.outputs[index])));
  return taggedHash("TapSighash", ...parts);
}
