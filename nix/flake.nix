# caretaker-nix: reproducible, sandboxed Crane builds for Rust workspaces. This is the reusable half of
# `tas-nix-build`, moved out of hosting-runtime (see README.md for the provenance and what is verified).
#
# For other repositories:
#   inputs.tas-nix.url = "git+https://github.com/webfold-ai/caretaker?dir=nix&rev=<40 hex>&shallow=1";
#   outputs = { tas-nix, ... }: tas-nix.lib.mkRustFlake { name = "..."; src = ./.; bins = { ... }; };
#
# Rules this file keeps (unchanged from tas-nix-build):
#  * No `nixConfig`. A flake must never be able to add substituters or trusted keys (builders run with
#    accept-flake-config = false). Crane's own flake.nix ships one that adds crane.cachix.org; it is inert here.
#  * Every input is locked by narHash in flake.lock; flake.lock changes are reviewed like Cargo.lock.
#  * Nothing here reads a consumer's source tree: the consumer passes `src`.
{
  description = "caretaker-nix: reproducible, sandboxed Crane builds for Rust workspaces";

  inputs = {
    # Release channel tarball (immutable URL + narHash get locked); one hash-checked download.
    nixpkgs.url = "https://channels.nixos.org/nixos-26.05/nixexprs.tar.xz";

    crane.url = "git+https://github.com/ipetkov/crane?ref=refs/tags/v0.24.0";

    rust-overlay = {
      url = "git+https://github.com/oxalica/rust-overlay?shallow=1";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    advisory-db = {
      url = "git+https://github.com/rustsec/advisory-db?shallow=1";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      advisory-db,
      ...
    }:
    let
      # Only x86_64-linux has been exercised. Adding a system is a one-line change here plus a
      # reproducibility run on it; nothing else is system specific.
      systems = [ "x86_64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;

      lib = import ./lib/default.nix { inherit nixpkgs crane rust-overlay advisory-db; };

      # Root of the repository (the flake lives in <repo>/nix; `self.sourceInfo` is the whole source tree).
      repo = self.sourceInfo.outPath;

      # The public-dependency fixture: exercises the whole pipeline (binary, every gate, SBOM) and carries
      # one deliberately non-reproducible crate (`fixture-canary`, a build script that embeds the wall
      # clock) as the negative control for `scripts/repro-check.sh`.
      fixture =
        system:
        lib.mkRustPipeline {
          inherit system;
          name = "fixture";
          src = ./tests/fixture;
          denyConfig = ./tests/fixture/deny.toml;
          # The fixture builds with caretaker's own pinned compiler.
          toolchainFile = repo + "/rust-toolchain.toml";
          bins = {
            fixture-svc = { };
            fixture-canary = { };
          };
        };
    in
    {
      inherit lib;

      templates = {
        rust-service = {
          path = ./templates/rust-service;
          description = "A Rust service built, gated, SBOM'd and imaged with caretaker-nix";
          welcomeText = ''
            Rust service template (caretaker-nix). Next steps:
              1. Edit flake.nix: set the rev, rename my-service, list git dependencies as inputs.
              2. git add -A && nix flake lock && nix flake check
              3. nix build .#my-service .#my-service-oci-layout
              4. nix run .#repro-check -- .#my-service
          '';
        };
        default = self.templates.rust-service;
      };

      packages = forAllSystems (system: (fixture system).packages);
      checks = forAllSystems (system: (fixture system).checks);
    };
}
