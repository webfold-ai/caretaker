# Changelog
## [0.6.0] - 2026-12-19

### Features

- **policy:** OpenBao transit signer for ML-DSA policy records; `caretakerctl policy keygen --transit` creates a non-exportable mldsa-87 key and prints its public anchor (Orca item 654) (`de25937`)

## [0.5.0] - 2026-12-16

### Features

- **bump:** private registry target kind for cargo and OCI (Orca item 534) (#107) (`18a8d0f`)
- **bump:** fail-closed registry release guard (Orca item 530) (#104) (`8091301`)
- **review:** review stamps as evidence and an advisory reviewer ranking (from PostHog/stamphog) (#97) (`279a705`)
- **ctl:** bump, drift, plan, merge subcommands over the existing libraries (`02ea9e6`)
- **verification:** PublishTarball gate refuses a publish whose tarball differs from its manifest (`dcf9495`)
- **caretakerd:** admission control and resolver amplification caps for the runner git endpoint (`bbc193f`)
- **caretakerd:** lease-authenticated runner git fetch/push endpoint (Orca item 186) (`b4db517`)
- **frontend-trial:** supply fixed tiny unit and FETCH-ACK adapter [prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy] (`cd71ec0`)
- **fleetsec:** wire kill-switch consumers (box-run patch, pre-push hook, gh shim), cached fail-safe gate (`d586360`)
- **fleetsec:** canaries, owner-triggered kill switch (dry-run), offline anomaly evaluation (`03b0068`)
- **runner:** private cargo registry (freighter) settings for remote jobs (`3bf8115`)
- **runner:** iotadb transport and CARETAKER_RUNNER opt-in for caretakerctl verify (`a1b00ba`)
- **runner:** opt-in roadrunner backend for cargo verification commands (`2f3c08e`)
- **pins:** --prefer-tags also leaves a rev pin behind when no release sits at the tip (orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR) (`a87c925`)
- **pins:** --prefer-tags promotes a branch pin to the release on its tip (add-blaze-to-caretaker-s-GNzrVyKXElJBQ5b9zx5HaS) (`a7a55a5`)
- **build-box:** provision blaze, and record that its derive boundary is fixed (add-blaze-to-caretaker-s-GNzrVyKXElJBQ5b9zx5HaS) (`3734af4`)
- **fleet:** tag the release the default branch declares — the step the job promised and never ran (add-blaze-to-caretaker-s-GNzrVyKXElJBQ5b9zx5HaS) (`d1d9b5c`)
- **verification:** the ResearchClaims gate (WF-RD-001), opt-in as profile rust-research (`8a719e5`)
- **verification:** DocClaim and ReleaseConfig see published GitHub releases (`21187a2`)
- **verification:** ReleaseConfig, DocClaim and InstalledBinary gates (rust-release profile) (`4db2f30`)
- **verify:** wire review-loop, findings, ledger and build-box gates into caretakerctl verify (`958ff13`)
- **deploy:** fleet-update job opens the pull request and reads the token from a file (#20) (`8ddb188`)
- **verification:** unwaivable Pins, BaseFresh and NoRegression gates (#21) (`bb29c80`)
- **toolchain:** reconcile Rust versions in image tags, compose, workflows; Toolchain verify gate (#19) (`04b9da5`)
- **gates:** absorb elephant-goldfish-model, security-audit-skill and sccache (`7c798b5`)
- **bench,profile:** port spbench to caretaker-spbench; add tiny-bench and puffin capabilities (`5d13b92`)
- **chaos:** port faultbox to caretaker-chaos (reqwest + serde_json, no transport/hashtrinity/relayfold) (`048bbde`)
- **pins:** --verify (hold back bumps that break the graph), crates of one git source move together, never stage an ignored lockfile (`dc05b3e`)

### Bug Fixes

- **freighter:** drop the fips feature for aws-lc-rs, and move off the unsound lru (#114) (`96b4d99`)
- **bump:** keep an existing CHANGELOG section instead of prepending a duplicate (Orca item 339) (`20031a5`)
- **bump:** a not-written receipt names no signer; refuse a group/other-accessible seed (`2375075`)
- **bump:** restore only files that differ; warn when evidence is unverifiable (`51d9e56`)
- **bump:** refuse --no-evidence; select a stable evidence signer and say when it is not (`393b453`)
- **bump:** one --force rule for both entry points; commit the bump's evidence deliberately (`3daf7ff`)
- **bump:** commit only what the bump changed, roll back on failure; test --force and --tier0 (`db8ea0f`)
- **merge:** build candidates in an isolated worktree, refuse when isolation is unproven (`e4f475f`)
- **drift:** iotadb is live, not retired; webtrainer is, with omnigenous (`9178730`)
- **ossf:** REPO_PATH_RE is a known placeholder; one builder for the substitution set (`375636e`)
- **ossf:** spaced known names after a dollar are ours; pin the identifier boundary (`7fe4f10`)
- **ossf:** restrict repo_path to the GitHub charset, escape the dot in the identity regex (`dda255e`)
- **ossf:** known placeholder after a dollar, broken braces and second-order scan (`7d9f38a`)
- **ossf:** refuse newlines, control characters and non-path import_entry in identity values (`3c04b9a`)
- **caretakerd:** adapt to telos PolicyVersions struct (no longer an iterator) (`12db735`)
- **ossf:** never render or ship an unrendered {{...}} placeholder (`2e36da6`)
- **caretakerd:** authenticate before the global admission lane (G1) (`16f4ed1`)
- **frontend-trial:** verify returned bytes and retain exit23 probe outputs [prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy] (`03bd243`)
- propagate checked Apache codec through talon (`31f5796`)
- **runner:** stray must_use attribute (`7811f19`)
- **verification:** InstalledBinary only assumes the primary binary is installed (`b9ad292`)
- **ossf:** store the fuzz manifest template as Cargo.toml.tmpl so git dependents resolve (#24) (`4ed8571`)
- **chaos:** DELETE /proxies frees the port; unnamed toxics are named after their type; harness speaks the real API (`6f31130`)

### Dependencies

- **caretaker:** sangsec -> talon v0.1.2 (#113) (`e9ebb56`)
- **iotadb:** caretaker's own iotadb and wirefold pins move to release tags (Orca item 426) (#111) (`3a99d9d`)
- clear RustSec advisories (zen-engine 2.1.8 -> zip 9.8.1, yoke 0.8.4); document 5 unfixable (`d75bf65`)
- **deps:** bump github/codeql-action/upload-sarif (#9) (`8432c81`)
- **deps:** bump github/codeql-action/upload-sarif (#6) (`e293df4`)
- **deps:** bump EmbarkStudios/cargo-deny-action from 1 to 2 (#5) (`c25ef41`)
- **deps:** bump actions/checkout from 4 to 7 (#4) (`a2a088d`)
- **deps:** bump actions/upload-artifact from 4 to 7 (#3) (`f070574`)
- **deps:** bump ossf/scorecard-action from 2.4.3 to 2.4.4 (#2) (`6386611`)

### Chores

- **ladder:** round 6 - iotadb 0.3.1, caretaker's and webfold's re-pins, what remains (Orca item 426) (#112) (`80da9c4`)
- **ladder:** cast v0.2.0 released - round 6's row, the refusal resolved (Orca item 563) (#110) (`2a08f96`)
- **ladder:** the tag ladder's round 5 - iotadb 0.3.0, three gate cells tightened, what remains from the consumers scan (Orca item 426) (#109) (`609a768`)
- the 2026-12 tag ladder, rounds 1-4, linked from the pin policy (Orca item 426) (#108) (`62a2a0d`)
- make caretaker's own gates run and honest (Orca item 556, reviewer ctx_089fbf0b985e) (`20db999`)
- port cargo-remote, async cache harvest and microVM handoff doc (item 511) (`faffbfb`)
- accept the microvm executor (item 482) (#100) (`bd99ec1`)
- move the crates + OCI registry into caretaker with its full history (workspace member) (#99) (`67ddc88`)
- **readme:** caretaker as a source forge for agents; registry, attribution, how it is built (#98) (`acbdd07`)
- land the model-check job from PR #96 on main (`0a20e35`)
- **caretaker-ml:** wire the ml gate into PR checks (#95) (`89007d9`)
- name security@webfold.ai as the disclosure address (#94) (`9b00438`)
- **verify:** design for per-gate evidence fields and skipped-not-passed (Orca item 365, Operately orca-item-365-first-slice-EElfgxU2pvZ9jcYZVpKCv) (#93) (`9bff133`)
- webfold-ml data-validation PR gate over the pinned iotadb validation main (#92) (`cf77178`)
- consume telos by semver tag v0.1.0 (Orca item 50) (`f1a76ba`)
- **notice:** first-party copyright holder is TWN Group Pty Ltd (Orca item 49, Operately compliance-and-release-no-En4yIIq8jf9DnFqRGGrrP7) (`ebe230c`)
- run the full-suite gate instead of --lib (Orca item 245) (`2e2eae3`)
- run the whole suite — check-full-suite.sh gate (Orca item 245) (#87) (`e633547`)
- **bump:** guard the mode guard's side effects and the wrapper registry (`5d9ab6a`)
- **bump:** run the receipt and guard rows in CI's --lib job, not only under tests/ (`b4ad176`)
- **bump:** mode-dependent rows skip visibly (or fail on demand) instead of passing hollow; hold the ignored twin to the key it configured (`df7f6ab`)
- **bump:** pin the receipt's signer on the not-written and git-ignored paths; document the seed-check bound (`684c8b9`)
- **ossf:** REPO_PATH_RE forms and doubled-space owners (red) (`cccae89`)
- **ossf:** spaced known names after a dollar, identifier boundary, half brace pair in a value (red) (`cf52d3d`)
- **verification:** refusal_7 pins the token anchors (ghp_ + 40 not matched, leading x not matched) (`54f628c`)
- **ossf:** repo_path charset, escaped dot in the identity regex, owner separator (red) (`b82c3c4`)
- **ossf:** detector decisions for dollar-prefixed known names, broken braces, second order (red) (`ad10f5a`)
- **ossf:** identity injection regression (red on main) (`bd762e2`)
- **verification:** refusal_7 covers all five GitHub token prefixes (`4b01410`)
- **ossf:** mutation tests for the placeholder detector, renderer and identity validation (`2ef8321`)
- **verification:** kill the PublishTarball surviving mutants; VACUOUS final line; table fix (`6275c38`)
- **ossf:** regression for unrendered placeholders (red on the old renderer) (`be9dbf3`)
- **item 187:** conduit merged into telos) (`1ad8949`)
- **caretakerd:** link the pre-auth residual to issue #71 (`e570923`)
- **caretakerd:** name the pre-auth lane residual; pin it and add the ignored z1 control (`c80157b`)
- **caretakerd:** widen the pre-auth lane in the per-lease test (`bc44bd8`)
- **caretakerd:** rustfmt the runner git endpoint; fix a baseline race in the global-cap test (`c5f8f9e`)
- **caretakerd:** satisfy clippy in runner_git tests (`8224f08`)
- adopt Developer Certificate of Origin 1.1 for contributions (`d67d7a6`)
- **frontend-trial:** source-only finite model and capability blockers [prepare-a-reviewed-finite-C4LrGZ99tW4ALnBRkoQTUy] (`5409f7b`)
- link the merged testing toolkit, list what is new, record conflicts, cite Skipped line (`3ad0506`)
- plan the verification stack (Hegel properties, Lean models, Bombadil UI runs) as caretaker gates (`b5a716e`)
- show the social card (`6fee546`)
- redraw social card on the Webfold brand (monochrome, hairline, folded paper) (`802e689`)
- rename Ptyktos to Webfold across docs, code identifiers and URLs (`59197bd`)
- use neutral names for the agent harness and SRE agent (`c1dea38`)
- scrub internal docs, personal paths and private links before going public (`d269e77`)
- cargo-slot in Rust - churn-based resource gate, one flock slot, capped scope (`449b49a`)
- select the checked policy string adapter in the consumer root (`7926c62`)
- enumerate permissive licences and the runner source (`985e093`)
- roadrunner git dependencies back on master (roadrunner#13 merged) (`1836902`)
- authenticate to an iotaDB that requires a key (IOTADB_KEY_FILE) (`7acb730`)
- rewrite README in plain English (`1690e01`)
- //github.com/webfold-ai/caretaker into yokoszn/repin-roadrunner-master (`81d85d6`)
- relock caretaker-runner's roadrunner crates at master 44ecbd8 (`f769984`)
- re-pin caretaker-runner's roadrunner crates to master (draft: needs roadrunner#10 merged, then relock) (`7b3e7c5`)
- re-pin caretaker-runner's roadrunner crates to master (draft: needs roadrunner#10 merged, then relock) (`ff40405`)
- lock roadrunner lease-client and runner-core (`2bbc542`)
- rustfmt caretaker-runner and its remote tests (`c6bf171`)
- lock caretaker-runner and runner-protocol (roadrunner branch master) (`45a7431`)
- take the memoryfold closing plans and the redundancy/SWOT audits from peregrine-agent (`e0c5797`)
- rev- and tag-pinned git sources name webfold-ai, not Ptyktos (`4b7f923`)
- **entireio:** the homes are telos and peregrine-agent — there is no intent in the loop (`5779d76`)
- the entireio feature map — what each of their components does, our home for it, and the gaps (`bcafd2c`)
- **pins:** a rev is the last resort — tag first, then branch = "main" (add-blaze-to-caretaker-s-GNzrVyKXElJBQ5b9zx5HaS) (`51b9536`)
- **features:** name provision-build-box-blaze.sh in the map (add-blaze-to-caretaker-s-GNzrVyKXElJBQ5b9zx5HaS) (`19ce500`)
- a feature map, and a check that keeps it honest (add-blaze-to-caretaker-s-GNzrVyKXElJBQ5b9zx5HaS) (`80fa659`)
- WF-RD-001 — the review-loop gate already enforces paper-review records (§16.4) (`5229b06`)
- WF-RD-001 in caretaker — control classes and the ResearchClaims gate spec, with what blocks it (`66103de`)
- **practices:** blaze as a build accelerator for the developer loop (#44) (`761986e`)
- **practices:** controls for the agent context line, steering injection and steering A/B (#42) (`953ba15`)
- why our agents wrap up — the always-on steering, the missing context number, and the measured fix (#43) (`ac7cb32`)
- the corrected A/B, and the YAML trap that broke the skill mid-experiment (`0255949`)
- why our agents wrap up - the always-on steering, the missing number, and what the fix measures (`7f12e9f`)
- **practices:** GitHub visibility + content moves, and the Orca/Operately workflow (`33e4e76`)
- the operating model for "throw apeiron at it", and the replay that measures it (ml-architecture-standard-BTwUDbiXW15j62dChOHIVi) (`25ccc44`)
- the ML standard asks the question before it picks the instrument (ml-architecture-standard-BTwUDbiXW15j62dChOHIVi) (`cca195e`)
- sangdb -> iotadb (files, identifiers, docs, deps) (`522d637`)
- **practices:** the testing engine - where each tool lands, decision per tool, mutation controls (`1ff4662`)
- **spbench:** proptest properties for the statistics engine; fix Sample::percentile on unsorted values (`9380a05`)
- **practices:** the fleet testing toolkit - proptest, Hegel, testscript-rs, Bombadil, Antithesis DST, Fluke, Madness (`068ee39`)
- running the Nix gates on the build box, and where verification tooling lives (`514f39f`)
- a written exemption applies to every check, not only DRIFT001 (`46faefc`)
- make this class of drift mechanically impossible to reintroduce (`0f46ad4`)
- the public names - iotadb, not sangdb; webfold-ai everywhere (`c140318`)
- the stack table was missing the console and the coding agent (`909eef4`)
- a consumable README, with the upstream and the original owners named (`4ae623a`)
- point at the rest of the stack - the evals, the caretaker, the store, the siblings (`1a102e4`)
- rustfmt (`fff8547`)
- NOTICE attributions, capability map, crate READMEs; CI installs spbench from the tree (`a2b4b24`)
- lay spbench out as a caretaker crate directory (moves and deletions only) (`405f5f5`)
- fold faultbox's 14 crates into one caretaker-chaos crate layout (pure moves) (`cbd2576`)
- Ptyktos/faultbox history under caretaker-chaos/ (subtree merge, unmodified tree) (`64fca2a`)
- Ptyktos/spbench history under caretaker-spbench/ (subtree merge, unmodified tree) (`0cd1224`)
- rustfmt (`8a394d4`)
- clippy clean under the newest stable (derive Default, is_none_or, modulo form) (`eaf74e9`)
- forward each direction to the other side (#3) (`95a41e9`)
- add ocr track for the ocr-vs-incumbents harness (#10) (`e8c54a9`)
- pin hashtrinity 8de00ef, transport 1f15139, relayfold 2a79c5a (#2) (`ae0b6ee`)
- e2e HTTP over the dialkey-authenticated peer mesh — 6/6 tests (`f63f82f`)
- fix supply-chain workflow + add governance baseline (`4f873ae`)
- HTTP dispatch over dialkey-authenticated BiStream + overwatch CLI (`fa92eaf`)
- add faultbox-overwatch row to crate layout table (`b0d3587`)
- faultbox daemon on transport::native peer mesh (iroh-free) (`55b27ce`)
- wire biota-kleis Seal into faultbox-auth (verbatim copy) (`2192b16`)
- Ptyktos-native TCP chaos proxy on transport + hashtrinity + relayfold (`cc95869`)
- README — first cut (spbench) (`e34595c`)
- **spbench:** drop release-plz.toml (replaced by caretakers-bump) (`9c7a8a0`)
- **spbench:** switch from release-plz to caretakers-bump (`70cd6c9`)
- **spbench:** fix release-plz body (was Ptyktos-coding-agent boilerplate) (`aad5640`)
- **spbench:** alpine+musl Dockerfile with CycloneDX SBOM (`46ada9f`)
- **spbench:** ci/cd + supply-chain rollout (drop dead submodule) (`7a453fd`)
- **spbench:** ci/cd + supply-chain rollout (`4a4778f`)
- **ptyktos:** ci/cd + supply-chain rollout (deny + audit + sbom + spbench) (`50a6597`)

**Diff vs 0.4.0:** see the compare view, e.g. `git diff v0.4.0...v0.5.0`.

<!-- generated by caretakers-bump -->

## [0.4.0] - 2026-11-13

First release from a single line of history: `main` (hardening, forgemark, QA checks) and the former
`caretaker/init` integration branch (relicense, Nix layer, bindings, pin tracking) are merged and
`main` is the default branch.

### Features

- **caretaker-bindings:** the fleet's language-bindings standard (#12, #13)
- **nix:** the reusable half of `tas-nix-build` as a flake any repository can take as one input (#9)
- **datasource, bump:** keep git dependency pins and compiler pins current, and make every change a release (#16)
- **qa:** caretaker as lifecycle owner for QA checks: visual regression, a11y, web security (#5)
- **evidence:** forgemark projects forge-transport runs onto the evidence stream (#4)

### Security and CI

- pin every GitHub Action by SHA, add gitleaks, unfilter supply-chain checks (#2)
- **forge:** the webhook handler fails closed on shared secrets under 32 bytes, with negative HMAC tests

### Licence and publication

- relicensed to Apache-2.0 (#8); public-release preparation with GitHub-only dependencies and no internal references (#10)

### Chores

- drop the unused `hashtrinity` workspace dependency (#15)
- serialise the process-global evidence-sink tests (#3); gitignore agent scratch (#7); docs (#11)
- rustfmt and clippy (`-D warnings`) clean across the merged workspace
## [0.3.0] - 2026-10-03

### Features

- land caretaker-emit and caretaker-harness as workspace members (`05f7714`)
- **caretakerd,dashboard:** daemonized compliance sweep + fleet matrix endpoint (`0ce3ea9`)
- **caretaker-ossf:** SSDLC tier profiles, fleet compliance reporting, evidence integration (`7725466`)
- **caretaker-ossf:** OpenSSF Scorecard compliance automation + templates (`93a9fcd`)
- **caretakerctl:** add `verify` -- standalone CI-step entry point (`3b90bf1`)
- **caretaker:** vendor invokr scheduling (HTTP API; substrate-clean shim) (`8be786e`)
- **caretaker:** add test gap review specialist (`5459c85`)
- **caretaker:** add forge code review agents (`2112a85`)

### Bug Fixes

- **caretaker-ossf:** refuse single-owner CODEOWNERS (bots are not reviewers) (`65731ac`)

### Chores

- **caretaker:** bump 0.1.0 → 0.2.0 [caretakers-bump] (`c943d7b`)
- gitignore vendor/ (already excluded from workspace) (`26fa6f0`)
- **caretaker-evidence:** minor cleanup after invokr merge (`530d6f7`)
- caretakers release-plz drop-in replacement (`02e52db`)
- **caretaker:** split clippy:rank0 into 4 parallel jobs + cache target/ (`290c9cf`)
- **caretakerd:** explicit bin target + release artifacts (`c6965a1`)
- **ptyktos:** ci/cd + supply-chain rollout (deny + audit + sbom + spbench) (`73a002f`)
- **caretaker:** ci/cd + supply-chain rollout (`e18d0d1`)
- TF + drift checker + tests (`b989195`)
- per-window markdown summary (`3515b47`)
- rename sang-codspeed binary to spbench everywhere (`ab2aa68`)
- integrate spbench (sang-codspeed) for SLO-cadence bench evidence (`04bcd63`)
- smoke test for the hot-path evidence pipeline (`6f3d4ea`)
- rank-0 gate evidence collector + S3 retention spec (`0dfd1bb`)
- implement the compliance evidence pipeline (Phase 1 of docs/COMPLIANCE.md §11) (`b20ffeb`)
- production hardening spec — compliance evidence for PCI-DSS + ISO 27001/9001/42001 + SOC 2 (`a2e6dc3`)
- wire GitLab + GitHub adapters into the daemon (`59b9044`)
- full Phase-1 implementation (HMAC-SHA256 + REST) (`7d0659e`)
- full Phase-1 implementation against gitlab.tas.twn.network (`a393c75`)
- update PLAN.md with threat intel + tier-aware + redact progress (`7c38ceb`)
- tier-aware auto-merge evaluator + bench (`60e06a7`)
- threat-intel layer (replay guard + token bucket + path guard) (`0c3a04f`)
- tier-config knobs + redact-proof integration test + bench (`1afc0ef`)
- wire Authorizer gate into candidate engine; daemon loads CedarStubAuthorizer (`b60cb9a`)
- secret-redaction helpers + Cedar-stub Authorizer + redaction of bearer tokens (`ed1f8de`)
- apeiron is FSL-1.1-Apache-2.0 — override cargo-deny's GPL heuristic (`aaba465`)
- CLI args wire Gitea adapter to webhook::register (`6a96655`)
- add bench suite (criterion.rs) + benchmarks/README.md (`5fb9cb3`)
- initial workspace (Phase 1 vertical slice + Phase 2 skeletons) (`3ab3e0a`)

**Diff vs 0.2.0:** see the compare view, e.g. `git diff v0.2.0...v0.3.0`.

<!-- generated by caretakers-bump -->
## [0.2.0] - 2026-10-03

### Features

- **caretakerd,dashboard:** daemonized compliance sweep + fleet matrix endpoint (`0ce3ea9`)
- **caretaker-ossf:** SSDLC tier profiles, fleet compliance reporting, evidence integration (`7725466`)
- **caretaker-ossf:** OpenSSF Scorecard compliance automation + templates (`93a9fcd`)
- **caretakerctl:** add `verify` -- standalone CI-step entry point (`3b90bf1`)
- **caretaker:** vendor invokr scheduling (HTTP API; substrate-clean shim) (`8be786e`)
- **caretaker:** add test gap review specialist (`5459c85`)
- **caretaker:** add forge code review agents (`2112a85`)

### Bug Fixes

- **caretaker-ossf:** refuse single-owner CODEOWNERS (bots are not reviewers) (`65731ac`)

### Chores

- gitignore vendor/ (already excluded from workspace) (`26fa6f0`)
- **caretaker-evidence:** minor cleanup after invokr merge (`530d6f7`)
- caretakers release-plz drop-in replacement (`02e52db`)
- **caretaker:** split clippy:rank0 into 4 parallel jobs + cache target/ (`290c9cf`)
- **caretakerd:** explicit bin target + release artifacts (`c6965a1`)
- **ptyktos:** ci/cd + supply-chain rollout (deny + audit + sbom + spbench) (`73a002f`)
- **caretaker:** ci/cd + supply-chain rollout (`e18d0d1`)
- TF + drift checker + tests (`b989195`)
- per-window markdown summary (`3515b47`)
- rename sang-codspeed binary to spbench everywhere (`ab2aa68`)
- integrate spbench (sang-codspeed) for SLO-cadence bench evidence (`04bcd63`)
- smoke test for the hot-path evidence pipeline (`6f3d4ea`)
- rank-0 gate evidence collector + S3 retention spec (`0dfd1bb`)
- implement the compliance evidence pipeline (Phase 1 of docs/COMPLIANCE.md §11) (`b20ffeb`)
- production hardening spec — compliance evidence for PCI-DSS + ISO 27001/9001/42001 + SOC 2 (`a2e6dc3`)
- wire GitLab + GitHub adapters into the daemon (`59b9044`)
- full Phase-1 implementation (HMAC-SHA256 + REST) (`7d0659e`)
- full Phase-1 implementation against gitlab.tas.twn.network (`a393c75`)
- update PLAN.md with threat intel + tier-aware + redact progress (`7c38ceb`)
- tier-aware auto-merge evaluator + bench (`60e06a7`)
- threat-intel layer (replay guard + token bucket + path guard) (`0c3a04f`)
- tier-config knobs + redact-proof integration test + bench (`1afc0ef`)
- wire Authorizer gate into candidate engine; daemon loads CedarStubAuthorizer (`b60cb9a`)
- secret-redaction helpers + Cedar-stub Authorizer + redaction of bearer tokens (`ed1f8de`)
- apeiron is FSL-1.1-Apache-2.0 — override cargo-deny's GPL heuristic (`aaba465`)
- CLI args wire Gitea adapter to webhook::register (`6a96655`)
- add bench suite (criterion.rs) + benchmarks/README.md (`5fb9cb3`)
- initial workspace (Phase 1 vertical slice + Phase 2 skeletons) (`3ab3e0a`)

**Diff vs 0.1.0:** see the compare view, e.g. `git diff v0.1.0...v0.2.0`.

<!-- generated by caretakers-bump -->

All notable changes to `caretaker` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- apeiron's `LICENSE` is Apache-2.0 (since 2026-10-05, apeiron commit `752e0c4`); entries in this file that call apeiron FSL-1.1-Apache-2.0 record an earlier state and are no longer accurate. caretaker itself is Apache-2.0.

### Added

- `caretaker-bindings`: the fleet's language-bindings standard. Classifies a repository
  (`facet`, `schemars`, `serde-only`, `no-types`), checks it against a versioned template
  (`etc/bindings-template.toml`, rules BND001..BND013), and plans or applies the manifest, generator
  examples, workflow and dev-dependencies that keep Python, TypeScript, Go and JSON Schema bindings in
  step with the Rust source. Rendered files are compared byte for byte, so a template change is
  drift in every repository that carries the old scaffold. See `docs/bindings-standard.md` and
  `docs/bindings-fleet-report.md`.
- Initial workspace skeleton: 18 crates forming the maintenance control plane
  substrate (caretakerd daemon, caretakerctl CLI, domain, forge trait + three
  adapters — GitHub / GitLab / Gitea+Forgejo — Cargo manager, datasource,
  inventory, planner, sandboxed worker, verification drivers, policy, merge
  engine, evidence store, web dashboard).
- Phase-1 vertical slice: full pipeline on Rust repositories through the
  Gitea/Forgejo adapter — discovery → Cargo.toml/lock extraction → crates.io
  version lookup → isolated `cargo update -p … --precise …` worktree →
  `cargo fmt/check/test/clippy` + `cargo-audit` + `cargo-deny` verification
  → forge-native PR/MR open with the `<!-- caretaker -->` plan trailer.
- Layered TOML policy bundles (built-in defaults → tenant → repo-local
  extension).
- ULID-based canonical identifiers (`ChangeId`, `PlanId`, `EvidenceId`,
  `EvaluationSubjectDigest`); hex-prefixed SHA-256 digests throughout.
- Append-only event log surface (`caretaker-domain::event`) — every state
  transition is recorded with actor, causation id, source/provider payload
  digest, and SHA-pinned SHA of the prior head SHA.

### Still to come (Phase 2)

- RustSec / OSV advisory ingestion pipeline + urgent remediation flow.
- Real `cargo-vet` and `cargo-semver-checks` integrations.
- Merge-candidate engine with synthetic merge + queue.
- Cross-repository internal crate graph (reverse-dependents, topological
  rollout plans).
- Cedar/OPA authorization on the merge action.
