# lore-runner on the Tasmanian Cloud build layer (tas-nix-build). See docs/NIX.md.
#   nix build .#lore-runner                      the runner daemon
#   nix build .#pipeline-intake                  the webhook -> build -> staged-release service
#   nix build .#lore-runner-sbom                 CycloneDX 1.5 SBOM (every crate)
#   nix build .#lore-runner-oci-layout           OCI image layout (also .#pipeline-intake-oci-layout)
#   nix flake check                              all six gates (fmt clippy test doc deny audit)
#   nix run .#repro-check -- .#lore-runner       build twice, compare
# Only git-tracked files are visible to Nix: `git add` before building.
{
  description = "lore-runner: remote-runner backend for lore on tas-nix-build";

  inputs = {
    # The build layer, pinned by revision (flake.lock carries the narHash; Nix refuses any other
    # tree). This is the head of hosting-runtime branch claude/vigilant-heisenberg-kjspke, which is
    # NOT merged: after the squash merge this rev may be unreachable. Re-pin to the merge commit
    # (docs/NIX.md, "Re-pinning"). Private repository: locked from a trusted checkout, builders get
    # the tree from the signed cache by narHash.
    tas-nix.url = "git+https://github.com/Tasmanian-Cloud/hosting-runtime?dir=nix&rev=b42be0f2381f77a09e6cc86bb42f6d398b2e7b7a&shallow=1";

    # Git dependencies named by Cargo.lock (flake = false, pinned by the same rev as the lock).
    apeiron = {
      url = "git+https://github.com/Ptyktos/apeiron?rev=255ca3018a0f06300153d905cb19b37ea548bb56&shallow=1";
      flake = false;
    };
    hashtrinity = {
      url = "git+https://github.com/Ptyktos/hashtrinity?rev=92a88636ab0e59ffe366ace07c019cd1f35a0bfa&shallow=1";
      flake = false;
    };
    relayfold = {
      url = "git+https://github.com/webfold-ai/relayfold?rev=84169b1a5720828eb0d4925fb840c1afd88f9df8&shallow=1";
      flake = false;
    };
    transport = {
      url = "git+https://github.com/webfold-ai/transport?rev=829b91fe7295559649842dcacd6a224b69ac6999&shallow=1";
      flake = false;
    };
    iotadb = {
      url = "git+https://github.com/webfold-ai/iotadb?rev=657dc93c3506ccb7f1c7d9169d4e149964857f20&shallow=1";
      flake = false;
    };
    saga = {
      url = "git+https://github.com/Tasmanian-Cloud/saga?rev=42890a089030e47e0bee4ea497fec6740ce15173&shallow=1";
      flake = false;
    };
  };

  outputs =
    { self, tas-nix, ... }@inputs:
    let
      pkgs = tas-nix.inputs.nixpkgs.legacyPackages.x86_64-linux;

      # TEMPORARY workaround for tas-nix defect 02 (docs/NIX.md, "Known limits"): hashtrinity_derive
      # does `#[path = "../../src/proc_masq.rs"]`, but Crane vendors each crate of a git checkout
      # alone, so the file is missing in the sandbox. The same tree with that file also inside the
      # crate and the path made local. Same rev (the lib checks it against Cargo.lock); the pinned
      # narHash is still of the untouched input. Delete this when the tas-nix pin carries the fix.
      hashtrinity =
        (pkgs.runCommand "hashtrinity-vendorable" { } ''
          cp -r ${inputs.hashtrinity} $out
          chmod -R u+w $out
          cp $out/src/proc_masq.rs $out/hashtrinity_derive/src/proc_masq.rs
          substituteInPlace $out/hashtrinity_derive/src/lib.rs \
            --replace-fail '#[path = "../../src/proc_masq.rs"]' '#[path = "proc_masq.rs"]'
        '')
        // {
          inherit (inputs.hashtrinity) rev;
        };

      # TEMPORARY workaround for tas-nix defect 03 (docs/NIX.md, "Known limits"): Crane runs
      # `cargo metadata` on the workspace of every git checkout, and saga's workspace is not standalone
      # (members reach sibling path dependencies such as hosting-core outside the repository), so the
      # saga checkout cannot be vendored. lore-runner uses one crate of it, saga-pipeline, which needs
      # only the root's [workspace.*] tables: the same tree with the other members removed. Same rev.
      saga =
        (pkgs.runCommand "saga-pipeline-only" { } ''
          cp -r ${inputs.saga} $out
          chmod -R u+w $out
          find $out/crates -mindepth 1 -maxdepth 1 ! -name saga-pipeline -exec rm -rf {} +
          sed -i '/^members = \[/,/^\]/c\members = ["crates/saga-pipeline"]' $out/Cargo.toml
          grep -q '^members = \["crates/saga-pipeline"\]$' $out/Cargo.toml
        '')
        // {
          inherit (inputs.saga) rev;
        };

      licence = "MIT OR Apache-2.0";
    in
    tas-nix.lib.mkRustFlake {
      name = "lore-runner";
      src = ./.;
      # No rust-toolchain.toml in this repository (rust-version 1.85); an exact release keeps the
      # build reproducible. Same release as hosting-runtime.
      rustChannel = "1.99.0";
      bins = {
        lore-runner = { };
        pipeline-intake = { };
      };
      # runner-core's source-checkout tests (`source::tests`) run `git` against local repositories.
      crateNativeBuildInputs = pkgs: [ pkgs.git ];
      # executor-oci's end-to-end tests need a Docker daemon (`docker create/exec`), which the Nix build
      # sandbox does not have: 5 tests fail with "failed to spawn docker". They stay in the Docker CI lane.
      testSkip = [
        "a_job_with_no_network_cannot_reach_the_network"
        "a_nonzero_exit_is_reported_as_failed_with_the_real_exit_code"
        "a_real_job_runs_end_to_end_and_streams_its_output"
        "a_timeout_is_reported_as_timed_out_not_hung_forever"
        "cleanup_removes_the_container_so_it_no_longer_exists"
      ];
      gitInputs = {
        "https://github.com/Ptyktos/apeiron" = inputs.apeiron;
        "https://github.com/Ptyktos/hashtrinity" = hashtrinity;
        "https://github.com/webfold-ai/relayfold" = inputs.relayfold;
        "https://github.com/webfold-ai/transport" = inputs.transport;
        "https://github.com/webfold-ai/iotadb" = inputs.iotadb;
        "https://github.com/Tasmanian-Cloud/saga" = saga;
      };
      # The lib's default licence label is the platform's AGPL; this repository is MIT OR Apache-2.0
      # (LICENSE-MIT, LICENSE-APACHE).
      oci.lore-runner.labels."org.opencontainers.image.licenses" = licence;
      oci.pipeline-intake.labels."org.opencontainers.image.licenses" = licence;
    };
}
