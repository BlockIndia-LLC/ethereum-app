// Checks nostr.js: BIP-340 signing against the vectors published with BIP-340, the event format,
// and (with "live") one encrypted note each way through the public relays.
// Usage: node nostr.test.mjs [live]
import { hex, unhex, utf8, bip340Verify } from "../secp.js";
import { schnorrKey, schnorrSign, makeEvent, newSecret, Session, KIND, RELAYS, eventId, bech32, publish, fetchEvent } from "../nostr.js";

let passed = 0, failed = 0;
function same(what, got, want) {
  if (got === want) passed++;
  else { failed++; console.log(`FAIL ${what}\n  got  ${got}\n  want ${want}`); }
}

// BIP-340 test vectors 0 and 1: secret key, public key, aux, message, signature
const V = [
  ["0000000000000000000000000000000000000000000000000000000000000003", "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
   "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000",
   "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"],
  ["b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef", "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
   "0000000000000000000000000000000000000000000000000000000000000001", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
   "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a"],
];
for (const [sk, pk, aux, msg, sig] of V) {
  const key = schnorrKey(unhex(sk));
  same("public key", hex(key.pub), pk);
  same("signature", hex(await schnorrSign(key, unhex(msg), unhex(aux))), sig);
}

// an event: the id is the hash NIP-01 names, and the signature is one for that id
const key = schnorrKey();
const ev = await makeEvent(key, KIND, [["p", "ab".repeat(32)]], "hello", 1700000000);
const id = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(JSON.stringify([0, ev.pubkey, 1700000000, KIND, ev.tags, "hello"])))));
same("event id", ev.id, id);
same("event signature", String(await bip340Verify(key.pub, unhex(ev.id), unhex(ev.sig))), "true");

// the names Nostr apps show (the two examples in NIP-19)
same("npub", bech32("npub", unhex("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d")), "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6");
same("npub, second", bech32("npub", unhex("7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e")), "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg");

if (process.argv[2] === "live") {
  // notes other people posted: this file's id and signature check agree with the network's
  const theirs = await new Promise(resolve => {
    const got = [], ws = new WebSocket(RELAYS[0]);
    const end = () => { try { ws.close(); } catch (e) { /* closed */ } resolve(got); };
    setTimeout(end, 8000);
    ws.onopen = () => ws.send(JSON.stringify(["REQ", "t", { kinds: [1], limit: 5 }]));
    ws.onmessage = m => { const d = JSON.parse(m.data); if (d[0] === "EVENT") got.push(d[2]); if (d[0] === "EOSE") end(); };
    ws.onerror = end;
  });
  same("the relay gave some public notes", String(theirs.length > 0), "true");
  for (const e of theirs) {
    same("id of a note from the network", hex(await eventId(e.pubkey, e.created_at, e.kind, e.tags, e.content)), e.id);
    same("its signature", String(await bip340Verify(unhex(e.pubkey), unhex(e.id), unhex(e.sig))), "true");
  }
  // a note of our own: posted, then read back
  const author = schnorrKey();
  const mine = await makeEvent(author, 1, [], "A test note from the Dabao Seedless Remote MPC signer's test suite.");
  const took = await publish(mine);
  console.log("  " + took.map(r => `${r.url} ${r.ok ? "took it" : "refused: " + r.why}`).join("; "));
  same("a relay took our note", String(took.some(r => r.ok)), "true");
  await new Promise(r => setTimeout(r, 1000));
  same("and gives it back", (await fetchEvent(mine.id))?.sig, mine.sig);
  const secret = newSecret();
  const got = { host: [], guest: [] };
  const mk = role => new Session(secret, role, { log: t => console.log(`  [${role}] ${t}`), onNote: n => got[role].push(n) });
  const host = mk("host"), guest = mk("guest"), stranger = new Session(newSecret(), "guest", { onNote: n => got.guest.push({ stray: n }) });
  await host.open(); await guest.open(); await stranger.open();
  const wait = (ok, ms) => new Promise(r => { const t0 = Date.now(); const i = setInterval(() => { if (ok() || Date.now() - t0 > ms) { clearInterval(i); r(ok()); } }, 100); });
  same("relays connected", String(await wait(() => host.connected > 0 && guest.connected > 0, 10000)), "true");
  console.log(`  host on ${host.connected} relay(s), guest on ${guest.connected}`);
  await new Promise(r => setTimeout(r, 1000));   // let the relays register the subscriptions
  await host.send({ type: "ping", n: 1 });
  await guest.send({ type: "pong", n: 2 });
  same("guest got the host's note", String(await wait(() => got.guest.length > 0, 10000)), "true");
  same("host got the guest's note", String(await wait(() => got.host.length > 0, 10000)), "true");
  await new Promise(r => setTimeout(r, 1500));
  same("each note once, none of its own, none for a stranger", JSON.stringify([got.guest.map(n => n.type), got.host.map(n => n.type)]), '[["ping"],["pong"]]');
  host.close(); guest.close(); stranger.close();
}

console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
