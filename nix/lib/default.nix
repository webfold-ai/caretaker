# The reusable half of tas-nix-build: what another repository's flake calls.
#
#   tas-nix.lib.mkRustFlake     { name; src; bins; ... }   a whole flake's outputs (packages, checks, apps, devShells)
#   tas-nix.lib.mkRustPipeline  { system; name; src; ... } the same, for one system, as an attrset you compose
#   tas-nix.lib.mkOciImage      { system; name; package; exe; ... }
#   tas-nix.lib.defaultDenyConfig                         the org-wide cargo-deny policy (a path)
#
# A consumer needs ONE input (this flake) and no copy of Crane, rust-overlay, the advisory database
# or nixpkgs: they come from here, locked by this flake's lock, so every repository on the platform
# builds with the same compiler, the same gates and the same advisory snapshot. Use
# `inputs.<x>.inputs.nixpkgs.follows` only if you must; the default keeps one nixpkgs.
#
# Nothing here reads hosting-runtime's source tree. The `slice` machinery that does stays in
# pipeline.nix and flake.nix.
{
  nixpkgs,
  crane,
  rust-overlay,
  advisory-db,
}:
let
  defaultSystems = [ "x86_64-linux" ];

  defaultDenyConfig = ./deny.default.toml;

  pkgsFor =
    system:
    import nixpkgs {
      inherit system;
      overlays = [ rust-overlay.overlays.default ];
    };

  gateNames = [
    "fmt"
    "clippy"
    "test"
    "doc"
    "deny"
    "audit"
  ];
  allGates = nixpkgs.lib.genAttrs gateNames (_: true);

  mkOciImage =
    { system, ... }@args:
    let
      pkgs = pkgsFor system;
    in
    (import ./oci.nix {
      inherit pkgs;
      inherit (pkgs) lib;
    }).image
      (builtins.removeAttrs args [ "system" ]);

  mkRustPipeline =
    {
      system,
      # Name of the workspace (derivation names, check names).
      name,
      # The workspace root (a path or flake `self`-relative path such as ./.). Only git-tracked
      # files are visible to a flake: `git add` new files.
      src,
      # { <binary-name> = { }; }, or a list of binary names. One package per binary.
      bins,
      lockFile ? src + "/Cargo.lock",
      # The compiler comes from <src>/rust-toolchain.toml, or from `rustChannel` ("1.99.0").
      toolchainFile ? src + "/rust-toolchain.toml",
      rustChannel ? null,
      # cargo-deny policy. Default: the shared one (lib/deny.default.toml). A repository with a
      # reviewed exception passes its own file (it replaces, it does not merge).
      denyConfig ? defaultDenyConfig,
      # Cargo.lock git source URL (no `git+`, query, fragment or `.git`) -> flake input
      # (`flake = false`, locked by rev and narHash). A git dependency with no entry here is an
      # evaluation error: builds never touch the network and never hold a credential.
      gitInputs ? { },
      # Native libraries / tools for the build (e.g. [ pkgs.openssl ] and [ pkgs.pkg-config ]).
      # Pass functions of pkgs: `extraBuildInputs = pkgs: [ pkgs.openssl ];`.
      extraBuildInputs ? (_: [ ]),
      extraNativeBuildInputs ? (_: [ ]),
      # Tools only a workspace crate's own build script needs (e.g. `pkgs: [ pkgs.protobuf ]` for
      # a prost/tonic build.rs). Not added to the dependency build, so dependencies stay cached.
      crateNativeBuildInputs ? (_: [ ]),
      # Extra environment for every cargo invocation.
      env ? { },
      # Turn a gate off by name; every gate defaults to ON. `{ audit = false; }` is a decision
      # to record, not a convenience.
      gates ? { },
      # Arguments for every cargo invocation of the dependency build and the binaries
      # (`--locked -p my-crate` restricts a large workspace to one member).
      cargoExtraArgs ? "--locked",
      # Test names (substrings) to skip because they need something outside the sandbox.
      testSkip ? [ ],
      # `cargo fmt` arguments (default: the whole workspace).
      fmtArgs ? "--all",
      # Keep only Cargo sources (and Cargo.toml/lock) in the build input. Set false when the
      # crates `include_str!` / `include_bytes!` other files, or have build scripts reading them.
      cleanSource ? true,
      # With cleanSource: also keep files for which `path: type: bool` is true (e.g.
      # `p: _: lib.hasSuffix ".proto" p` for a build.rs that reads .proto files). Cargo sources
      # (rs, toml, lock, build scripts) are always kept.
      extraSourceFilter ? null,
      # { <binary> = { exe ? <binary>; user ? "65532:65532"; labels ? {}; extraContents ? []; }; }
      # builds <binary>-oci (docker archive) and <binary>-oci-layout (OCI layout, digest known
      # before any push).
      oci ? { },
      sbom ? true,
      # Put sccache on the development shell's PATH as cargo's RUSTC_WRAPPER (disk cache, 10G cap).
      # Never applied to package or gate derivations: they stay hermetic and reproducible.
      devShellSccache ? true,
      # Package version in derivation names (the binary itself carries Cargo's version).
      version ? "0.1.0",
    }:
    let
      pkgs = pkgsFor system;
      lib = pkgs.lib;
      tc = import ./toolchain.nix {
        inherit pkgs;
        file = if builtins.pathExists toolchainFile then toolchainFile else null;
        channel = rustChannel;
      };
      craneLib = (crane.mkLib pkgs).overrideToolchain (_: tc.build);
      mk = import ./pipeline.nix {
        inherit
          pkgs
          lib
          craneLib
          advisory-db
          gitInputs
          ;
      };
      # cargo-deny `sources`: allow exactly the git repositories that are flake inputs.
      allowGit = lib.concatMapStringsSep ", " (u: "\"${u}\"") (lib.attrNames gitInputs);
      denyFile = builtins.toFile "deny.toml" (
        builtins.replaceStrings [ "allow-git = []" ] [ "allow-git = [ ${allowGit} ]" ] (
          builtins.readFile denyConfig
        )
      );
      binAttrs = if builtins.isList bins then lib.genAttrs bins (_: { }) else bins;
      cleaned =
        if !cleanSource then
          src
        else if extraSourceFilter == null then
          craneLib.cleanCargoSource src
        else
          lib.cleanSourceWith {
            inherit src;
            name = "source";
            filter = path: type: craneLib.filterCargoSources path type || extraSourceFilter path type;
          };
      p = mk.pipeline {
        inherit
          name
          lockFile
          fmtArgs
          gitInputs
          version
          cargoExtraArgs
          testSkip
          ;
        denyConfig = denyFile;
        src = cleaned;
        bins = binAttrs;
        crateExtraArgs = {
          nativeBuildInputs = extraNativeBuildInputs pkgs ++ crateNativeBuildInputs pkgs;
        };
        extraArgs = {
          buildInputs = extraBuildInputs pkgs;
          nativeBuildInputs = extraNativeBuildInputs pkgs;
        } // lib.optionalAttrs (env != { }) { inherit env; };
      };
      on = g: (allGates // gates).${g};
      checks = lib.filterAttrs (g: _: on g) p.checks;
      images = lib.mapAttrs (
        bin: o:
        (import ./oci.nix { inherit pkgs lib; }).image (
          {
            name = bin;
            package = p.bins.${bin};
            exe = bin;
          }
          // o
        )
      ) oci;
      unknownOci = lib.filter (b: !(binAttrs ? ${b})) (lib.attrNames oci);
      reproScript = pkgs.writeShellScriptBin "tas-repro-check" (builtins.readFile ../scripts/repro-check.sh);
    in
    assert
      unknownOci == [ ] || throw "tas-nix-build: oci names binaries that are not in bins: ${lib.concatStringsSep ", " unknownOci}";
    {
      inherit (p) deps;
      inherit checks;
      bins = p.bins;
      sbom = p.sbom;
      oci = images;
      toolchain = tc;
      # Ready to drop into flake outputs (see mkRustFlake).
      packages =
        p.bins
        // lib.optionalAttrs sbom { "${name}-sbom" = p.sbom; }
        // lib.concatMapAttrs (b: i: {
          "${b}-oci" = i.archive;
          "${b}-oci-layout" = i.layout;
        }) images
        // {
          default = p.bins.${lib.head (lib.attrNames p.bins)};
        };
      apps.repro-check = {
        type = "app";
        program = "${reproScript}/bin/tas-repro-check";
        meta.description = "Build an installable twice and compare the results byte for byte";
      };
      devShell = craneLib.devShell (
        {
          packages = [
            pkgs.cargo-deny
            pkgs.cargo-audit
            pkgs.cargo-cyclonedx
            pkgs.skopeo
            pkgs.jq
            pkgs.git
          ] ++ lib.optional devShellSccache pkgs.sccache;
        }
        # sccache (mozilla/sccache, Apache-2.0) in the development shell only: cargo runs there with
        # a writable home and a persistent cache. The sandboxed package and gate derivations stay
        # hermetic (no wrapper, no cache outside the store), so `tas-repro-check` still compares
        # byte-identical builds; crane's dependency derivation is their cache. Incremental
        # compilation is off because sccache cannot cache it.
        // lib.optionalAttrs devShellSccache {
          RUSTC_WRAPPER = "${pkgs.sccache}/bin/sccache";
          SCCACHE_CACHE_SIZE = "10G";
          CARGO_INCREMENTAL = "0";
        }
      );
    };

  # Whole-flake convenience: every system, standard output names.
  mkRustFlake =
    {
      systems ? defaultSystems,
      ...
    }@args:
    let
      forAll = nixpkgs.lib.genAttrs systems;
      per = forAll (system: mkRustPipeline (builtins.removeAttrs args [ "systems" ] // { inherit system; }));
    in
    {
      packages = nixpkgs.lib.mapAttrs (_: x: x.packages) per;
      checks = nixpkgs.lib.mapAttrs (
        _: x: nixpkgs.lib.mapAttrs' (g: v: nixpkgs.lib.nameValuePair "${args.name}-${g}" v) x.checks
      ) per;
      apps = nixpkgs.lib.mapAttrs (_: x: x.apps) per;
      devShells = nixpkgs.lib.mapAttrs (_: x: { default = x.devShell; }) per;
    };
in
{
  inherit
    mkRustPipeline
    mkRustFlake
    mkOciImage
    defaultDenyConfig
    gateNames
    ;
}
