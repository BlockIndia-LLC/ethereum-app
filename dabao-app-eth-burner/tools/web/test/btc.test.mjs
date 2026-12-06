// Checks btc.js and secp.js against the test vectors published with BIP-341 and BIP-340.
// Usage: node btc.test.mjs <wallet-test-vectors.json>
//   (https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json)
import { readFileSync } from "node:fs";
import { hex, unhex, bip340Verify } from "../secp.js";
import { taprootOutputKey, p2trAddress, p2trScript, parse, serialize, taprootSighash, txid, vsize } from "../btc.js";

const vectors = JSON.parse(readFileSync(process.argv[2], "utf8"));
let passed = 0, failed = 0;
function same(what, got, want) {
  if (got === want) passed++;
  else { failed++; console.log(`FAIL ${what}\n  got  ${got}\n  want ${want}`); }
}

// addresses of keys with no script path
for (const v of vectors.scriptPubKey.filter(v => v.given.scriptTree === null)) {
  const q = await taprootOutputKey(unhex(v.given.internalPubkey));
  same("output key", hex(q), v.intermediary.tweakedPubkey);
  same("script", hex(p2trScript(q)), v.expected.scriptPubKey);
  same("address", p2trAddress(q, "bc"), v.expected.bip350Address);
}

// key path spending: the hash each input signs, for every hash type in the vectors
for (const v of vectors.keyPathSpending) {
  const raw = unhex(v.given.rawUnsignedTx);
  const tx = parse(raw);
  same("parse and serialize", hex(serialize(tx)), v.given.rawUnsignedTx);
  const spent = v.given.utxosSpent.map(u => ({ value: BigInt(u.amountSats), script: unhex(u.scriptPubKey) }));
  for (const input of v.inputSpending) {
    const { txinIndex, hashType, merkleRoot } = input.given;
    const sighash = await taprootSighash(tx, txinIndex, spent, hashType);
    same(`sighash of input ${txinIndex} (hash type ${hashType})`, hex(sighash), input.intermediary.sigHash);
    if (merkleRoot === null) {
      const q = await taprootOutputKey(unhex(input.intermediary.internalPubkey));
      same(`output key of input ${txinIndex}`, hex(p2trScript(q)), v.given.utxosSpent[txinIndex].scriptPubKey);
      // the published signature is one for that key and that hash
      const signature = unhex(input.expected.witness[0]).subarray(0, 64);
      same(`published signature of input ${txinIndex}`, await bip340Verify(q, sighash, signature), true);
      same(`published signature, other hash`, await bip340Verify(q, sighash.map(b => b ^ 1), signature), false);
    }
  }
  // the signed transaction, as published
  const signed = parse(unhex(v.auxiliary.fullySignedTx));
  same("signed transaction round trip", hex(serialize(signed)), v.auxiliary.fullySignedTx);
  // a txid covers no witness: dropping them changes nothing
  same("txid ignores witnesses", await txid(signed), await txid({ ...signed, inputs: signed.inputs.map(i => ({ ...i, witness: [] })) }));
  same("vsize is below the full size", vsize(signed) < serialize(signed).length, true);
}

// BIP-340 test vector 0
same("BIP-340 vector 0", await bip340Verify(
  unhex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"), new Uint8Array(32),
  unhex("e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")), true);

console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
