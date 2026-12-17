// Runs the reference wasm32 binding (../wasm, the contract README.md states) in
// node, the way the LangWatch loader does: no imports, the ABI called directly.
//
//   node scripts/wasm32-probe.js <binding.wasm> tests/fixtures/caretaker-ulids.txt
//
// Every ULID of caretaker's fixture goes through `lw_redact_output_at` bare and
// behind `chg_` - 400 ids that must come back unchanged - then the credential
// controls, which must come back redacted. The clock is the host's:
// `BigInt(Date.now())` through the i64 parameter.
//
// A trap (`unreachable`: a clock read on a target without a clock), a missing
// export or `usize::MAX` is a failure. There is no fallback to the input.
"use strict";

const fs = require("node:fs");

const [wasmPath, fixturePath] = process.argv.slice(2);
if (!wasmPath || !fixturePath) {
  console.error("usage: wasm32-probe.js <binding.wasm> <fixture.txt>");
  process.exit(2);
}

/** `usize::MAX` as wasm32 sees it: the input was not UTF-8. */
const NOT_UTF8 = 0xffffffff;
/** The one marker the core writes. */
const MARKER = "[REDACTED]";

const fixture = fs
  .readFileSync(fixturePath, "utf8")
  .split("\n")
  .filter((line) => line.trim() !== "" && !line.startsWith("#"));
if (fixture.length !== 200) {
  console.error(`the fixture is ${fixture.length} lines, not 200`);
  process.exit(2);
}

let core;
try {
  core = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(wasmPath)), {}).exports;
} catch (error) {
  console.error(`FAIL the binding did not load: ${error.message}`);
  process.exit(1);
}
for (const name of ["memory", "lw_alloc", "lw_free", "lw_redact_output_at", "lw_output_ptr"]) {
  if (core[name] === undefined) {
    console.error(`FAIL the binding does not export ${name}`);
    process.exit(1);
  }
}

/** `redactText(text, nowUnixMs)` through the ABI; a trap propagates. */
function redact(text, nowUnixMs) {
  if (text.length === 0) return "";
  const input = Buffer.from(text, "utf8");
  const ptr = core.lw_alloc(input.byteLength);
  if (ptr === 0) throw new Error("lw_alloc returned null");
  try {
    new Uint8Array(core.memory.buffer, ptr, input.byteLength).set(input);
    const length = core.lw_redact_output_at(ptr, input.byteLength, BigInt(nowUnixMs));
    if (length === NOT_UTF8) throw new Error("the value is not valid UTF-8");
    if (length === 0) return "";
    // The buffer may have grown during the call, so read it after it returned.
    return Buffer.from(new Uint8Array(core.memory.buffer, core.lw_output_ptr(), length)).toString(
      "utf8",
    );
  } finally {
    core.lw_free(ptr, input.byteLength);
  }
}

const now = Date.now();
let kept = 0;
let changed = 0;
let trapped = 0;
for (const ulid of fixture) {
  for (const id of [ulid, `chg_${ulid}`]) {
    try {
      const out = redact(id, now);
      if (out === id) kept += 1;
      else {
        changed += 1;
        console.error(`CHANGED ${id} -> ${JSON.stringify(out)}`);
      }
    } catch (error) {
      trapped += 1;
      console.error(`TRAP on ${id}: ${error.message}`);
      break;
    }
  }
}

const credentials = [
  ["token=", "supersecretvalue123"],
  ["Authorization: Bearer ", "supersecretvalue123"],
  ["postgres://app:", "hunter2", "@db/x"],
  ["api_key: ", "ghp_16C7e42F292c6912E7710c838347Ae178B4a"],
];
let redacted = 0;
for (const parts of credentials) {
  const text = parts.join("");
  let out;
  try {
    out = redact(text, now);
  } catch (error) {
    trapped += 1;
    console.error(`TRAP on ${JSON.stringify(text)}: ${error.message}`);
    continue;
  }
  const secret = parts[1];
  if (out.includes(secret) || !out.includes(MARKER)) {
    console.error(`LEAK ${JSON.stringify(text)} -> ${JSON.stringify(out)}`);
    continue;
  }
  redacted += 1;
}

console.log(`WASM32_PROBE ids_kept=${kept} of 400 ids_changed=${changed} credentials_redacted=${redacted} of ${credentials.length} traps=${trapped} now=${now}`);
if (kept !== 400 || changed !== 0 || redacted !== credentials.length || trapped !== 0) {
  process.exit(1);
}
