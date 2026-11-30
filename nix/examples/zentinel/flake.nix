# Example: a THIRD-PARTY workspace (zentinel, github.com/zentinelproxy/zentinel, Pingora based, 763 locked
# crates, one git dependency) built with tas-nix-build's library. Copy this file into a checkout of
# zentinel at the revision you want (it was run against a87800d, 0.6.51), `git add flake.nix`, set the
# tas-nix rev, `nix flake lock`, then `nix build .#zentinel`. It shows the three library hooks a real
# workspace needs: `gitInputs` (with a build-time patch of a pinned source), `crateNativeBuildInputs`
# (protoc for one crate's build.rs, not part of the cached dependency build) and `extraSourceFilter`
# (.proto files survive the Cargo-only source cleaning), plus `cargoExtraArgs` to build one member.
# Cold on 4 CPUs this takes tens of minutes (vendoring 763 crates is one derivation each) and a few GiB.
{
  description = "zentinel (public Pingora-based proxy) built with the tas-nix-build library";
  inputs = {
    tas-nix.url = "git+https://github.com/webfold-ai/caretaker?dir=nix&rev=REPLACE_WITH_40_HEX_REV&shallow=1";
    gateway-api-rs = {
      url = "git+https://github.com/kube-rs/gateway-api-rs?rev=1265c85370eb9a0fd72b55634a5e99bea4fea713&shallow=1";
      flake = false;
    };
  };
  outputs = { self, tas-nix, gateway-api-rs, ... }:
    let
      pkgs = tas-nix.inputs.nixpkgs.legacyPackages.x86_64-linux;
      # The pinned gateway-api-rs commit has a workspace member whose `readme = "../README.md"`
      # escapes its package directory, which `cargo package` (Crane's git vendoring) refuses.
      # Patch the source at build time (public pinned input, content otherwise unchanged); the
      # patched derivation carries the input's rev so the lock/rev check still applies.
      gatewayApiPatched = (pkgs.runCommand "gateway-api-rs-patched" { } ''
        cp -r ${gateway-api-rs} $out
        chmod -R u+w $out
        sed -i '/^readme *=/d' $out/extensions/inference/Cargo.toml
      '') // { rev = gateway-api-rs.rev; };
    in
    tas-nix.lib.mkRustFlake {
      name = "zentinel";
      src = ./.;
      bins.zentinel = { };
      cargoExtraArgs = "--locked -p zentinel-proxy";
      gitInputs = { "https://github.com/kube-rs/gateway-api-rs" = gatewayApiPatched; };
      extraNativeBuildInputs = pkgs: [ pkgs.cmake pkgs.perl pkgs.pkg-config ];
      crateNativeBuildInputs = pkgs: [ pkgs.protobuf ];
      extraSourceFilter = path: _: pkgs.lib.hasSuffix ".proto" path;
    };
}
