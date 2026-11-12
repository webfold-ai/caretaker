# The language-bindings standard

Repositories whose Rust types form an API that other languages consume (an HTTP API, an SDK, an
event schema) tend to grow hand-written copies of those types in TypeScript, Python and Go, and the
copies drift. The standard moves that work to generation: the Rust source is the single description,
the bindings are generated from it and committed, and CI fails when they are stale.

`caretaker-bindings` is the tool that classifies a repository, checks it against a versioned
template, and plans or applies the scaffold. It is a library plus a binary (the same shape as
`caretaker-bump`), and it depends on no other caretaker crate.

```bash
caretaker-bindings fleet  ~/projects            # one line per repository
caretaker-bindings check  --deny-warnings repo  # exit 1 on an error (or a warning)
caretaker-bindings plan   repo                  # dry run: what would change
caretaker-bindings plan   repo --apply          # write it (nothing is committed or pushed)
```

## Classes

The class says how the repository's types can reach other languages.

| Class | When | What the standard generates |
|---|---|---|
| `facet` | a type derives `facet::Facet` | Python, TypeScript, Go and JSON Schema, through [`wirefold_facet`](https://github.com/webfold-ai/wirefold) |
| `schemars` | a type derives `schemars::JsonSchema` | one JSON Schema document per root; other languages read that with their own generator |
| `serde-only` | types derive serde and nothing that describes a schema | nothing. Serde has a wire form but no schema, so there is nothing to generate from |
| `no-types` | no type derives serde, Facet or JsonSchema | nothing to bind |

`serde-only` is the common case today and it is deliberately a warning (BND001), not an error: the
fix is a choice about which types are the public API, and a tool should not make it. Deriving
`JsonSchema` or `Facet` on those types moves the repository into a class that can be generated.

A schema derive written `#[cfg_attr(feature = "x", derive(facet::Facet))]` is understood: the plan
records `features = ["x"]`, adds `[[example]] name = "gen_bindings" required-features = ["x"]` (so a plain
`cargo test` skips the generator), and the workflow runs it with `--features x`. A package in a
subdirectory (no root `Cargo.toml`) is selected with `--manifest-path`, not `-p`.

The scan is a source scan, not a compile. It reads `#[derive(..)]` lists (including `cfg_attr`),
ignores comments, and skips `target`, `vendor`, `fixtures`, `templates` and similar. It can be wrong
about types in inline `mod x { }` blocks or produced by macros, so every path it proposes is
reviewed and the generated example is compiled in CI.

## What a conforming repository carries

```
bindings/bindings.toml              human-owned: what is bound, and what is left out
bindings/...                        generated: do not edit
<package>/examples/gen_bindings.rs  rendered from the template: do not edit
.github/workflows/bindings.yml      rendered from the template: runs the generators, fails on a diff
```

`bindings.toml`:

```toml
version = 1

[[generator]]
package = "my-api"
kind = "facet"                      # or "schemars"
roots = ["crate::model::Job", "crate::model::State"]
exclude = ["crate::model::Internal"]

# An SDK keeps its generated types inside its own package, and gates the derive behind a feature so
# that users of the library do not pay for facet:
#   features = ["facet"]              # passed as --features; the [[example]] gets required-features
#   locked = false                    # when Cargo.lock is not committed (a library's), drop --locked
#   [generator.outputs]               # per-target paths, relative to the repository root (Facet only)
#   python = "python/my_sdk/_generated.py"
#   typescript = "src/generated.ts"

[[ignore]]                          # leave a whole package out, with a reason
package = "my-api-mcp"
reason = "MCP tool parameters, not a public API"
```

A schemars generator deletes its own `bindings/schema/<crate>/` directory before writing (template
v2), so the schema of a root that was removed or excluded does not outlive it. A package cannot be
both a `[[generator]]` and an `[[ignore]]`; the manifest is refused (BND002) until one is removed.

Caretaker appends types to `roots` and never removes one. A type that derives a schema and is in
neither `roots` nor `exclude` is BND008, which is how a new public type cannot silently miss the
bindings. An `[[ignore]]` without a reason is refused.

## Rules

| Id | Severity | Meaning |
|---|---|---|
| BND001 | template (`serde_only`, default warning) | serde types, none derives a schema |
| BND002 | error | the manifest is missing or does not parse |
| BND003 | error | a package with schema-bearing types has no `[[generator]]` |
| BND004 | error | a generator lists no roots |
| BND005 | error | a scaffold file (generator example, workflow) is missing |
| BND006 | error | a scaffold file differs from what the template renders |
| BND007 | error | a generated output is missing |
| BND008 | error | a public type derives a schema and is neither a root nor excluded |
| BND009 | error | the package has no `src/lib.rs`, so an example cannot name its types |
| BND010 | error | a dependency the generator needs is missing, `wirefold_facet` is pinned to a revision other than the template's, or a generator that needs `features` lacks the feature or the example's `required-features` |
| BND011 | warning | the manifest names a type or package the scan cannot find |
| BND012 | info | a Cargo manifest did not parse and was left out (a template, say) |
| BND013 | info | a package is deliberately ignored; the reason is shown |
| BND014 | error | a Facet package whose repository pins a Rust older than the template's `facet.min_rust` (1.90), by `rust-toolchain` or the package's `rust-version` |

## How the template is enforced

`etc/bindings-template.toml` is versioned. Every rendered file starts with a line naming the version
that produced it, and `check` re-renders each file from the current template and compares it byte
for byte with what is on disk. So a hand edit and an out-of-date scaffold are the same finding,
BND006, and the message says which. Changing anything the template renders means bumping `version`;
every repository that carries the old scaffold then reports BND006 until `plan --apply` refreshes
it. That is the mechanism: the template is not advice, a repository either matches it or has a
finding.

The wirefold_facet pin (`wirefold_facet_rev`) lives in the template too, so moving the fleet to a
new release is one change plus the drift it produces: a repository that already depends on
`wirefold_facet` at another revision is BND010, and `plan --apply` rewrites the `rev` in its
`Cargo.toml`. A dependency inherited with `workspace = true` is not edited; the plan says the pin in
the workspace manifest must change.

## What it does not do

- **It does not run the generators.** The outputs come from compiling the repository's own types,
  which only that repository's toolchain can do. `plan --apply` therefore leaves BND007 open until
  someone runs `cargo run --example gen_bindings -p <package>` and commits `bindings/`. The same
  command is what the workflow runs, so CI cannot pass on stale outputs.
- **It does not commit, push or open change requests.** Per `AGENTS.md`, the daemon proposes and a
  human approves; this crate only produces files.
- **It does not write through symbolic links.** The repositories it edits are other people's
  checkouts, so a link anywhere on a destination path (`examples/gen_bindings.rs -> ~/.bashrc`, say)
  is an error, as is a `..` or absolute path. This is a check, not a lock: plans are meant to be
  applied to a worktree the daemon owns.
- **It does not choose the public API.** Roots are proposed from derives, because a derive is the
  author saying "this has a schema". Choosing which `serde-only` types to derive on is the human step.
- **It does not give other languages a codec.** The generated code reads and writes the JSON wire
  form with each language's standard library. Calling wirefold's binary formats from other languages
  is a separate piece of work; see wirefold's `docs/BINDINGS.md`.

## Known limits

- A package that has both `Facet` and `JsonSchema` derives is generated as `facet`; its
  `JsonSchema`-only types are not roots.
- Generic types are not proposed as roots (they need a concrete instantiation); they are listed in
  the plan's notes.
- The workflow assumes the repository's dependencies resolve on a stock runner. A repository with
  private git dependencies needs its own authentication step added by hand, and then that edit is
  BND006 until the template grows a hook for it.
