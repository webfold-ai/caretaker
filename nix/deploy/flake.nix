# Managed Freighter deployment build: the repo's own nix/package.nix and nix/module.nix on pinned nixpkgs / crane / rust-overlay.
#
# The only private dependency is a git crate (Tasmanian-Cloud/lore). The Nix daemon holds no GitHub credential, so that
# source is supplied as a directory produced by `cargo vendor --locked` on a host that has GitHub access
# (see README.md). Its path is read from FREIGHTER_VENDOR_DIR, which makes evaluation impure: build with `--impure`.
# flake.lock pins only public inputs and resolves without credentials.
{
  description = "Freighter private registry (managed deployment build)";
  inputs = {
    nixpkgs.url = "https://releases.nixos.org/nixos/26.05/nixos-26.05.13627.c56a87d8e41c/nixexprs.tar.xz?narHash=sha256-4D%2B5oPvxkOa6tTCWXi4jwRfmWhDXGRSrX4%2BeOTItLh0%3D";
    crane.url = "github:ipetkov/crane/32daa78aa882b7a43c508d1d5a5ad18a7968d731";
    rust-overlay = {
      url = "github:oxalica/rust-overlay/51c6dc40d18552701f7c5c62e3f7a5fc899f7132";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };
  outputs = { self, nixpkgs, crane, rust-overlay }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
      baseLib = (crane.mkLib pkgs).overrideToolchain (p: p.rust-bin.stable."1.99.0".minimal);

      vendorEnv = builtins.getEnv "FREIGHTER_VENDOR_DIR";
      vendorSrc =
        if vendorEnv == ""
        then throw "set FREIGHTER_VENDOR_DIR to the output directory of `cargo vendor --locked` and build with --impure (see nix/deploy/README.md)"
        else builtins.path { path = vendorEnv; name = "freighter-vendor-src"; };

      # `cargo vendor` source-replacement config for this repo's Cargo.lock (one private git source).
      vendored = pkgs.runCommand "freighter-vendored-deps" { } ''
        mkdir -p $out
        cat > $out/config.toml <<EOT
        [source.crates-io]
        replace-with = "vendored-sources"

        [source."git+https://github.com/Tasmanian-Cloud/lore.git?rev=4bffa76bc782a6ed7354111ac3e733db2aec50c9"]
        git = "https://github.com/Tasmanian-Cloud/lore.git"
        rev = "4bffa76bc782a6ed7354111ac3e733db2aec50c9"
        replace-with = "vendored-sources"

        [source.vendored-sources]
        directory = "${vendorSrc}"
        EOT
      '';
      withVendor = extra: lib: lib // {
        buildPackage = a: lib.buildPackage (a // { cargoVendorDir = vendored; } // extra);
        buildDepsOnly = a: lib.buildDepsOnly (a // { cargoVendorDir = vendored; } // extra);
      };

      freighter = pkgs.callPackage ../package.nix { craneLib = withVendor { } baseLib; };

      # SELF-MINTED AUTH PROOF VARIANT ONLY: filesystem-auth-backend instead of cloudflare-auth-backend.
      # It must never be deployed to a production-promoted environment.
      freighter-proof = pkgs.callPackage ../package.nix {
        craneLib = withVendor {
          cargoExtraArgs = "-p freighter --locked --no-default-features --features filesystem-index-backend,filesystem-auth-backend";
        } baseLib;
      };

      # nix/module.nix evaluated alone with a stub `systemd.services` option, so the unit it defines can be read out and
      # run on a host that is not NixOS (see unit-from-module.sh). This is NOT a NixOS activation.
      unitDefinition = (pkgs.lib.evalModules {
        modules = [
          ../module.nix
          { options.systemd.services = pkgs.lib.mkOption { type = pkgs.lib.types.attrsOf pkgs.lib.types.anything; default = { }; }; }
          {
            config = {
              _module.args = { inherit pkgs; };
              services.webfold-freighter = {
                enable = true;
                package = freighter;
                credentialFile = "/run/freighter/staging.yaml";
                credentialUnit = "freighter-credential.service";
              };
            };
          }
        ];
      }).config.systemd.services.webfold-freighter;
    in {
      packages.${system} = { default = freighter; inherit freighter freighter-proof; };
      lib = { inherit unitDefinition; };
    };
}
