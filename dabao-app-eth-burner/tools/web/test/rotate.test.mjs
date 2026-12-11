// Runs the page's three-party demo, the change to a new key included, outside a browser.
// The parties are mpc.wasm: the board's own code.
// Usage: node rotate.test.mjs [path to mpc.wasm]   (default: ../mpc.wasm)
import { readFileSync } from "node:fs";
import { demo, useWasm } from "../mpc.js";

const file = process.argv[2] ?? new URL("../mpc.wasm", import.meta.url);
await useWasm(readFileSync(file));
const lines = [];
const result = await demo(line => { lines.push(line); console.log(line); });
const want = ["A next key was created beside the one in use: every party holds both.",
  "Before the change, each key signs for itself only: yes.",
  "After the change the new key is the one in use, and the old shares are erased: yes.",
  "Changing keys with no next key: refused.", "All checks passed."];
const missing = want.filter(w => !lines.includes(w));
for (const m of missing) console.log(`FAIL: no line "${m}"`);
console.log(result.pass && !missing.length ? "rotate: passed" : "rotate: FAILED");
process.exit(result.pass && !missing.length ? 0 : 1);
