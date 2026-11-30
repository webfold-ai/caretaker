# A Rust service on the caretaker-nix build layer (the reusable half of tas-nix-build).
#   nix build .#my-service              the binary
#   nix build .#checks.x86_64-linux.my-service-clippy      one gate (fmt clippy test doc deny audit)
#   nix flake check                     all gates
#   nix build .#my-service-sbom         CycloneDX SBOM
#   nix build .#my-service-oci-layout   OCI image layout (manifest digest = index.json)
#   nix run .#repro-check -- .#my-service    build twice, compare
# Only git-tracked files are visible to Nix: `git add` before building.
{
  description = "my-service";

  inputs = {
    # Pin the build layer by revision. flake.lock records the narHash of that tree too, and Nix refuses any
    # other tree. Replace REPLACE_WITH_40_HEX_REV with a commit on caretaker's default branch (keep
    # `shallow=1`: it is part of the input's identity in flake.lock).
    tas-nix.url = "git+https://github.com/webfold-ai/caretaker?dir=nix&rev=REPLACE_WITH_40_HEX_REV&shallow=1";

    # Git dependencies of your Cargo.lock are inputs too (flake = false, pinned by rev), e.g.:
    # transport = {
    #   url = "git+https://github.com/webfold-ai/transport?rev=<40 hex>&shallow=1";
    #   flake = false;
    # };
  };

  outputs =
    { self, tas-nix, ... }@inputs:
    tas-nix.lib.mkRustFlake {
      name = "my-service";
      src = ./.;
      bins = {
        my-service = { };
      };
      # Cargo.lock git source (no `git+`, query or fragment) -> the input above.
      # gitInputs = { "https://github.com/webfold-ai/transport" = inputs.transport; };
      oci.my-service = { };
      # Native libraries: extraBuildInputs = pkgs: [ pkgs.openssl ];
      # Turn a gate off only with a recorded reason:  gates = { audit = false; };
    };
}
