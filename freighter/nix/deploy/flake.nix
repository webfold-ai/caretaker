# Managed Freighter deployment build: the repo's own nix/package.nix and nix/module.nix on pinned nixpkgs / crane / rust-overlay.
#
# Private git dependencies recorded in Cargo.lock are not fetched by Nix (the Nix daemon holds no credential). They are supplied
# as a directory produced by `cargo vendor --locked` on a host that has access (see vendor.sh and README.md); its path is read from
# FREIGHTER_VENDOR_DIR, which makes evaluation impure: build with `--impure`.
#
# The vendor directory is bound to this checkout's Cargo.lock: vendor.sh records the Cargo.lock sha256 in the directory, this flake
# refuses a directory whose record differs from the Cargo.lock it is building, and refuses one that lacks a locked package.
# The git source-replacement stanzas below are generated from Cargo.lock, so no revision is written twice.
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
      lib = pkgs.lib;
      baseLib = (crane.mkLib pkgs).overrideToolchain (p: p.rust-bin.stable."1.99.0".minimal);

      cargoLockPath = ../../../Cargo.lock; # the caretaker workspace lock (freighter/ is a workspace member)
      cargoLock = builtins.fromTOML (builtins.readFile cargoLockPath);
      cargoLockSha = builtins.hashFile "sha256" cargoLockPath;
      lockedPackages = builtins.filter (p: p ? source) cargoLock.package;

      # Git sources from Cargo.lock (single source of truth for url and revision): "git+<url>[?rev=|?tag=|?branch=<v>]#<commit>".
      # The caretaker workspace lock holds all three kinds (rev, tag and branch pins), so each is replaced as written.
      gitSources = lib.unique (map (p: p.source) (builtins.filter (p: lib.hasPrefix "git+" p.source) lockedPackages));
      gitStanza = source:
        let
          noFrag = builtins.head (lib.splitString "#" source);
          urlQuery = lib.splitString "?" (lib.removePrefix "git+" noFrag);
          kv = if builtins.length urlQuery == 2 then lib.splitString "=" (builtins.elemAt urlQuery 1) else [ ];
          refLine =
            if kv == [ ] then ""
            else if builtins.length kv == 2 && builtins.elem (builtins.elemAt kv 0) [ "rev" "tag" "branch" ]
            then "${builtins.elemAt kv 0} = \"${builtins.elemAt kv 1}\"\n"
            else throw "unsupported git source in Cargo.lock: ${source}";
        in
        if builtins.length urlQuery > 2
        then throw "unsupported git source in Cargo.lock: ${source}"
        else ''
          [source."${noFrag}"]
          git = "${builtins.elemAt urlQuery 0}"
          ${refLine}replace-with = "vendored-sources"
        '';

      vendorEnv = builtins.getEnv "FREIGHTER_VENDOR_DIR";
      vendorSrc =
        if vendorEnv == ""
        then throw "set FREIGHTER_VENDOR_DIR to the directory made by vendor.sh (cargo vendor --locked) and build with --impure (see nix/deploy/README.md)"
        else builtins.path { path = vendorEnv; name = "freighter-vendor-src"; };

      # The vendor directory must be the one made for THIS Cargo.lock.
      recorded = vendorSrc + "/.cargo-lock.sha256";
      vendorChecked =
        if !(builtins.pathExists recorded)
        then throw "vendor directory has no .cargo-lock.sha256: make it with nix/deploy/vendor.sh"
        else if lib.removeSuffix "\n" (builtins.readFile recorded) != cargoLockSha
        then throw "vendor directory was made for a different Cargo.lock (recorded ${lib.removeSuffix "\n" (builtins.readFile recorded)}, this checkout ${cargoLockSha}); re-run vendor.sh"
        else
          let
            # cargo vendor names a crate directory `name`, or `name-version` when several versions are vendored
            missing = builtins.filter
              (p: !(builtins.pathExists (vendorSrc + "/${p.name}") || builtins.pathExists (vendorSrc + "/${p.name}-${p.version}")))
              lockedPackages;
          in
          if missing != [ ]
          then throw "vendor directory lacks locked packages: ${lib.concatMapStringsSep ", " (p: "${p.name} ${p.version}") missing}"
          else vendorSrc;

      vendored = pkgs.runCommand "freighter-vendored-deps" { passAsFile = [ "stanzas" ]; stanzas = lib.concatMapStrings gitStanza gitSources; } ''
        mkdir -p $out
        {
          echo '[source.crates-io]'
          echo 'replace-with = "vendored-sources"'
          echo
          cat "$stanzasPath"
          echo '[source.vendored-sources]'
          echo 'directory = "${vendorChecked}"'
        } > $out/config.toml
      '';
      withVendor = extra: l: l // {
        buildPackage = a: l.buildPackage (a // { cargoVendorDir = vendored; } // extra);
        buildDepsOnly = a: l.buildDepsOnly (a // { cargoVendorDir = vendored; } // extra);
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
      unitDefinition = (lib.evalModules {
        modules = [
          ../module.nix
          { options.systemd.services = lib.mkOption { type = lib.types.attrsOf lib.types.anything; default = { }; }; }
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
      lib = { inherit unitDefinition cargoLockSha; };
    };
}
