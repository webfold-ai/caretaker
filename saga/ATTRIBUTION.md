# Attribution

saga is an Apache-2.0 project (see `LICENSE`, `NOTICE`). This file lists what was taken from or modelled on other
projects. It is a factual inventory, not legal advice. Every statement of independent authorship below is a
**maintainers' statement that has not been independently verified**.

## Vendored third-party files

None found. A search for SPDX, copyright and GPL markers in the tree (2026-11-29) found only `LICENSE`.

## Modelled on, or reimplemented from, other work

| item | prior work | licence | what we know |
|---|---|---|---|
| `crates/runner/src/ansible.rs` | Ansible Runner's phase model (apply, verify, compensate) | Apache-2.0 (ansible-runner); Ansible itself is GPL-3.0-or-later | Runs playbooks natively through Galvanize (`galvanize_playbook::run_playbook_file`); it does not shell out to `ansible-playbook` or embed Ansible code. Galvanize's own provenance is in its `ATTRIBUTION.md` |
| `crates/recipe-renderer/src/konflate.rs` | "Konflate", described in the file header as the inspiration for a 3-way semantic merge | licence not verified here | Header says "Konflate-inspired"; no source comparison has been done. Owner to confirm what was taken, if anything |
| `crates/runner/src/talm.rs`, `tofu.rs` | Talm and OpenTofu command-line tools | check upstream | Shell out to the upstream binaries; no upstream code is included |
| `crates/cozystack-provider` | Cozystack resources and labels | Apache-2.0 (Cozystack) | Uses Cozystack's public resource shapes through Galvanize's Kubernetes client |
| `crates/fleet-lease/proofs` | Lean 4 and Aeneas toolchain | Apache-2.0 (Aeneas, Lean) | Proofs are authored here; the toolchain is not vendored |

## Flagged for counsel

1. Whether the Ansible Runner phase model and the Konflate-inspired merge engine are original work or derive from
   upstream code (see `CLEANROOM.md`).
2. Use of third-party product names.
3. Git history before the publish-prep change contained build-box logs and deployment names (see `PURGE-saga.md`);
   do not publish that history unpurged.
