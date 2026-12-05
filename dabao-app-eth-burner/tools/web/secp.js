// secp256k1 and BIP-340 in plain big-number arithmetic: no code shared with the boards or with mpc.wasm.
// Used to check what the parties produce, never to make a signature: no secret passes through here.
export const hex = b => [...b].map(x => x.toString(16).padStart(2, "0")).join("");
export const unhex = h => Uint8Array.from(h.match(/../g) ?? [], x => parseInt(x, 16));
export const utf8 = s => new TextEncoder().encode(s);
export const sha256 = async b => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
export const concat = (...parts) => Uint8Array.from(parts.flatMap(p => [...p]));
export async function taggedHash(tag, ...parts) { const t = await sha256(utf8(tag)); return sha256(concat(t, t, ...parts)); }

export const P = 2n ** 256n - 2n ** 32n - 977n;
export const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
export const G = [0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n];
export const mod = (a, m) => ((a % m) + m) % m;
export function pow(b, e, m) { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }
export const big = b => BigInt("0x" + (hex(b) || "0"));
export function add(a, b) {
  if (!a) return b; if (!b) return a;
  let l;
  if (a[0] === b[0]) { if (a[1] !== b[1]) return null; l = mod(3n * a[0] * a[0] * pow(2n * a[1], P - 2n, P), P); }
  else l = mod((b[1] - a[1]) * pow(b[0] - a[0], P - 2n, P), P);
  const x = mod(l * l - a[0] - b[0], P);
  return [x, mod(l * (a[0] - x) - a[1], P)];
}
export function mul(p, k) { let r = null; for (; k > 0n; k >>= 1n) { if (k & 1n) r = add(r, p); p = add(p, p); } return r; }

export async function bip340Verify(xonly, message, signature) {
  if (xonly.length !== 32 || signature.length !== 64) return false;
  const x = big(xonly), r = big(signature.subarray(0, 32)), s = big(signature.subarray(32));
  if (x >= P || r >= P || s >= N) return false;
  const c = mod(pow(x, 3n, P) + 7n, P);
  let y = pow(c, (P + 1n) / 4n, P);
  if (mod(y * y, P) !== c) return false;
  if (y & 1n) y = P - y;
  const e = mod(big(await taggedHash("BIP0340/challenge", signature.subarray(0, 32), xonly, message)), N);
  const R = add(mul(G, s), mul([x, y], N - e));
  return !!R && !(R[1] & 1n) && R[0] === r;
}


// The point with this x and an even y (BIP-340 "lift_x"), or null.
export function liftX(x) {
  if (x >= P) return null;
  const c = mod(pow(x, 3n, P) + 7n, P);
  const y = pow(c, (P + 1n) / 4n, P);
  if (mod(y * y, P) !== c) return null;
  return [x, y & 1n ? P - y : y];
}

export const bytes32 = n => unhex(n.toString(16).padStart(64, "0"));
