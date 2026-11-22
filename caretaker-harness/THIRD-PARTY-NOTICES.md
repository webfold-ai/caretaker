# Third-party notices — `caretaker-harness`

This crate lifts code from two upstream Apache-2.0 / MIT projects. The
manifest format and runner are purpose-built for the caretaker / spbench
/ faultbox plane; nothing of substance is lifted from bombadil because
its published surface is a property-based UI fuzzer (the manifest is
*inspired* by bombadil's declarative phase structure, not lifted from
it).

## `imjasonh/testscript-rs` (Apache-2.0)

Files in `src/scenario.rs` are lifted from
<https://github.com/imjasonh/testscript-rs>.

| This crate | Upstream |
|---|---|
| `src/scenario.rs::Script` | `src/parser.rs::Script` |
| `src/scenario.rs::TxtarFile` | `src/parser.rs::TxtarFile` |
| `src/scenario.rs::Command` | `src/parser.rs::Command` |
| `src/scenario.rs::parse` | `src/parser.rs::parse` |
| `src/scenario.rs::parse_file_header` | `src/parser.rs::parse_file_header` |
| `src/scenario.rs::parse_command_line` | `src/parser.rs::parse_command_line` |

### License

Apache-2.0. SPDX header on the file: `// SPDX-License-Identifier: Apache-2.0`.

### Modifications

- Renamed `Error::parse_error` to a typed `ParseError` enum (the
  upstream uses `Box<dyn Error>`; we want `thiserror`-friendly variants).
- Replaced upstream's `Error::Generic(String)` with a single-string
  error variant, used by callers in wave 3.
- The runner (`src/harness.rs::run_command`, `run_script`) is
  purpose-built: a std::process-based runner for the wave-2 needs
  (exit-code + negation + condition-skip). Correction (2026-11-22): this
  notice used to say upstream's runner is an incomplete stub. That is not
  true of `testscript-rs` 0.2.10 on crates.io, whose `src/run/` implements
  `exec`, `stdout`, `stderr`, `cmp`, `exists`, `cp`, `env`, `stdin`, `wait`,
  `kill` and conditions. The runner here stays because `run_manifest` drives
  scripts at run time and a deleted lifted test would trip the unwaivable
  `NoRegression` gate; see `docs/practices/testing-engine.md` for the plan to
  consolidate onto the crate.

## `antithesishq/bombadil` (MIT, by way of conceptual lift)

The *manifest* format in `src/manifest.rs` is *inspired* by bombadil's
declarative phase structure (a `[[phases]]` array a runner executes in
order; properties checked across the run; an impurity log toggle), but
NO code is lifted from bombadil. Reason: bombadil's published crate is
a property-based UI fuzzer (`lib/bombadil/{antithesis,driver,fuzzer,
render,runner,specification,tree}.rs`); lifting its manifest format
would require lifting its `Runner` types wholesale, which depend on
`antithesis_sdk::assert` and the LTL evaluator — outside the scope of
what caretaker-harness needs. The TOML schema here is purpose-built.

If a future wave lands a formal lift from bombadil, this notice is
where the audit trail starts.

## `proptest-rs/proptest` (Apache-2.0 OR MIT)

Not lifted in this crate. Lifted into spbench/src/property.rs (see
that repo's `THIRD-PARTY-NOTICES`).

## `antithesishq/fluke` (MIT)

Not lifted in this crate. The *impurity log concept* is lifted into
spbench/src/impurity.rs (see that repo's `THIRD-PARTY-NOTICES`). fluke
itself is Nix-specific (it patches Nix to log impurities during a
build); we lift only the schema of "what inputs does a run depend on"
and the deterministic-fingerprint idea.
