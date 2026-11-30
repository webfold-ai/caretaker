# The Crane pipeline: one deps derivation, one package per binary, and one derivation per gate.
#
#   pipeline { name; src; lockFile; denyConfig; bins }   a self-contained workspace
#   slice    { name; members; siblings; lockFile; bins }  a slice of hosting-runtime's workspace
#
# Both return { deps; bins; checks; sbom; vendorDir }.
#
# `pipeline` is also what `lib.mkRustPipeline` (lib/default.nix) builds on for other repositories:
# it needs nothing from hosting-runtime. `slice` is the only part that reads this repository
# (`self`, `inputs`); without them it throws.
{
  pkgs,
  lib,
  craneLib,
  advisory-db,
  # Cargo.lock git source URL -> pinned flake input (flake = false, with a `rev`).
  gitInputs ? { },
  self ? null,
  inputs ? { },
}:
let
  defaultVersion = "0.1.0";

  normUrl = u: lib.removeSuffix ".git" u;

  # `git+https://host/org/repo.git?rev=..#<sha>` -> { url = "https://host/org/repo"; rev = "<sha>"; }
  parseGitSource =
    source:
    let
      noPrefix = lib.removePrefix "git+" source;
      frag = lib.splitString "#" noPrefix;
      base = lib.head (lib.splitString "?" (lib.head frag));
    in
    {
      url = normUrl base;
      rev = lib.last frag;
    };

  # Vendoring that never touches the network and never needs a credential: every git checkout
  # is replaced by the pinned flake input (already in the store, or substituted by narHash from
  # the signed cache). A git source with no input, or a locked rev that differs from the input's
  # rev, is an evaluation error: fail closed.
  overrideVendorGitCheckoutFor =
    gitInputs: ps: drv:
    let
      p = lib.head ps;
      g = parseGitSource p.source;
      # An input is keyed by its repository URL, or by "<url>#<rev>" when one workspace locks the same
      # repository at two revisions (e.g. a dependency pinned at one commit and a crate that lives on
      # another branch of that same repository). The "<url>#<rev>" key wins when both exist.
      input =
        gitInputs."${g.url}#${g.rev}" or gitInputs.${g.url}
          or (throw "tas-nix-build: Cargo.lock names git source ${p.source} but flake.nix has no input for ${g.url}; add one (scripts/pin-input.sh) and review it like a dependency");
    in
    assert
      (input.rev or null) == g.rev
      || throw "tas-nix-build: ${g.url} is locked to ${g.rev} in Cargo.lock but the flake input is at ${input.rev or "?"}";
    drv.overrideAttrs (_: {
      src = input;
    });

  vendorFor =
    gitInputs: lockFile:
    craneLib.vendorCargoDeps {
      cargoLock = lockFile;
      cargoLockContents = builtins.readFile lockFile;
      # Only the lock matters for vendoring. A directory that holds nothing but the lock keeps a
      # consumer's whole source tree (and any .cargo/config in it) out of the vendoring step.
      src = pkgs.writeTextDir "Cargo.lock" (builtins.readFile lockFile);
      overrideVendorGitCheckout = overrideVendorGitCheckoutFor gitInputs;
    };

  # Advisories deliberately ignored by the repo's own deny.toml are ignored by the audit gate
  # too: one list, in one reviewed file.
  auditIgnores =
    denyFile:
    let
      d = builtins.fromTOML (builtins.readFile denyFile);
    in
    lib.concatMapStringsSep " " (id: "--ignore ${id}") (d.advisories.ignore or [ ]);

  mkCore =
    {
      name,
      src,
      lockFile,
      denyConfig,
      bins,
      gitInputs,
      version ? defaultVersion,
      # Arguments for every cargo invocation of the dependency build (e.g. `-p one-crate` to
      # build the dependencies of one member of a large workspace only).
      cargoExtraArgs ? "--locked",
      # Tests that cannot run inside the sandbox's one-crate view (name substrings, passed as
      # `--skip`). Each entry is a decision to record where it is set.
      testSkip ? [ ],
      fmtArgs ? "--all",
      extraArgs ? { },
      # Extra arguments for the binaries, gates and SBOM but not the dependency derivation.
      crateExtraArgs ? { },
      # Extra arguments for the dependency derivation only (not for the package or the gates).
      depsExtraArgs ? { },
    }:
    let
      # A lock file addressed by its own contents (see `pathOf` in `slice`): a path literal in
      # a flake carries the whole flake source tree as context.
      lockStable = builtins.path {
        path = lockFile;
        name = "Cargo.lock";
      };
      vendorDir = vendorFor gitInputs lockStable;
      common = {
        inherit src version;
        pname = name;
        strictDeps = true;
        cargoVendorDir = vendorDir;
        inherit cargoExtraArgs;
      } // extraArgs;

      # Everything except the dependency build also gets `crateExtraArgs`: native tools that only a
      # workspace crate's own build script needs (the dependency build stubs the workspace crates, so
      # their build scripts do not run there, and adding the tool to `common` would rebuild every
      # dependency).
      commonCrate = common // crateExtraArgs;

      deps = craneLib.buildDepsOnly (common // depsExtraArgs);

      mkBin =
        bin: _:
        craneLib.buildPackage (
          commonCrate
          // {
            pname = bin;
            cargoArtifacts = deps;
            cargoExtraArgs = "${cargoExtraArgs} --bin ${bin}";
            # Tests are their own gate (checks.*-test); the package build only builds.
            doCheck = false;
          }
        );
      binPkgs = lib.mapAttrs mkBin bins;

      checks = {
        fmt = craneLib.cargoFmt {
          inherit src version;
          pname = name;
          cargoExtraArgs = fmtArgs;
        };
        clippy = craneLib.cargoClippy (
          commonCrate
          // {
            cargoArtifacts = deps;
            # --no-deps: path dependencies outside this workspace (hashtrinity, saga) are not
            # ours to lint here. Every warning is an error, as in the repo's CI convention.
            cargoClippyExtraArgs = "--all-targets --no-deps -- --deny warnings";
          }
        );
        test = craneLib.cargoTest (
          commonCrate
          // {
            cargoArtifacts = deps;
            cargoTestExtraArgs =
              "--no-fail-fast" + lib.optionalString (testSkip != [ ]) (" -- " + lib.concatMapStringsSep " " (t: "--skip ${t}") testSkip);
          }
        );
        doc = craneLib.cargoDoc (
          commonCrate
          // {
            cargoArtifacts = deps;
            cargoDocExtraArgs = "--no-deps --workspace";
            env = (commonCrate.env or { }) // {
              RUSTDOCFLAGS = "--deny warnings";
            };
          }
        );
        deny = craneLib.cargoDeny (
          commonCrate
          // {
            cargoArtifacts = null;
            # cargo-deny takes no package selection: not the build's `-p ...`.
            cargoExtraArgs = "";
            cargoDenyChecks = "bans licenses sources";
            # cargo-deny reads ./deny.toml; the policy is an argument, not a file the source
            # happens to contain (without this a repository that forgot it gets the permissive
            # built-in default, which allows nothing and reports every licence).
            preBuild = "cp -f ${denyConfig} ./deny.toml";
          }
        );
        audit = craneLib.cargoAudit {
          inherit src advisory-db version;
          pname = name;
          # `yanked` is ignored on purpose: the sandbox has no network, so cargo-audit cannot
          # query the crates.io index and would only print an unactionable error. Yanked
          # releases are checked at lock-update time (scripts/lock-audit.sh), where the network
          # is available. Advisories come from the pinned advisory-db input, offline.
          cargoAuditExtraArgs = "--deny warnings --ignore yanked ${auditIgnores denyConfig}";
        };
      };

      # CycloneDX SBOM of the resolved dependency graph, generated offline from the vendored
      # sources. Crane has no SBOM support of its own (checked: no mention in its source or docs).
      sbom = craneLib.mkCargoDerivation (
        commonCrate
        // {
          pnameSuffix = "-sbom";
          cargoArtifacts = null;
          doInstallCargoArtifacts = false;
          nativeBuildInputs = [ pkgs.cargo-cyclonedx ];
          buildPhaseCargoCommand = ''
            CARGO_NET_OFFLINE=true cargo cyclonedx --format json --spec-version 1.5 --all-features
          '';
          installPhaseCommand = ''
            mkdir -p $out
            find . -name '*.cdx.json' -not -path './target/*' | sort | while read -r f; do
              cp "$f" "$out/$(basename "$f")"
            done
          '';
          doCheck = false;
        }
      );
    in
    {
      inherit
        deps
        checks
        sbom
        vendorDir
        ;
      bins = binPkgs;
    };
in
{
  pipeline = args: mkCore ({ extraArgs = { }; inherit gitInputs; } // args);

  slice =
    {
      name,
      members,
      siblings,
      lockFile,
      bins,
      testSkip ? [ ],
    }:
    assert self != null || throw "tas-nix-build: slice needs the hosting-runtime source (self)";
    let
      root = builtins.readFile (self + "/Cargo.toml");
      rootDeny = builtins.readFile (self + "/deny.toml");

      # The workspace manifest says `members = [ ...all 50 crates... ]` and reaches sibling
      # checkouts through relative paths. A slice keeps everything else (versions, lints,
      # workspace.dependencies) verbatim, narrows `members`, and moves the pinned siblings to
      # vendor/<name> inside the source root. `exclude = ["vendor"]` stops cargo from promoting
      # them to workspace members (path dependencies under the root otherwise are).
      beforePatch = lib.head (lib.splitString "\n[patch." root);
      mParts = lib.splitString "members = [" beforePatch;
      afterMembers = lib.concatStringsSep "\n]" (lib.tail (lib.splitString "\n]" (lib.elemAt mParts 1)));
      memberList = lib.concatMapStringsSep ", " (m: "\"crates/${m}\"") members;
      narrowed = "${lib.head mParts}members = [ ${memberList} ]\nexclude = [ \"vendor\" ]${afterMembers}";
      rewritten = builtins.replaceStrings
        [ "../../../hashtrinity" "../../../saga" ]
        [ "vendor/hashtrinity" "vendor/saga" ]
        narrowed;
      patches = ''

        # tas-nix-build: flake-owned [patch] section. The workspace's own [patch] sections point
        # at sibling checkouts whose layout has drifted from the pinned revs (see
        # docs/tas-nix-build.md). The GitHub hashtrinity URL is redirected to the one pinned
        # hashtrinity input so the types unify. (servelet used to name a self-hosted GitLab URL for
        # hashtrinity that builders cannot reach and needed a second section; it names the GitHub
        # rev now.)
        [patch."https://github.com/webfold-ai/hashtrinity"]
        hashtrinity = { path = "vendor/hashtrinity" }
        hashtrinity_derive = { path = "vendor/hashtrinity/hashtrinity_derive" }
        hashtrinity_codegen = { path = "vendor/hashtrinity/hashtrinity_codegen" }
      '';
      manifest =
        pkgs.runCommand "Cargo.toml"
          {
            text = rewritten + patches;
            passAsFile = [ "text" ];
          }
          "cp $textPath $out";

      # Fail closed, with a message, when the workspace manifest pins a flake-pinned repository
      # at another revision than the flake does. Without this the slice's lock (written for the
      # flake's rev) and the manifest disagree and the failure is cargo trying to clone the
      # manifest's rev from inside the sandbox ("network failure seems to have happened").
      manifestRevs =
        url:
        map (m: lib.elemAt m 1) (
          builtins.filter builtins.isList (
            builtins.split ''git = "${lib.escapeRegex url}(\.git)?"[^}]*rev = "([0-9a-f]{40})"'' root
          )
        );
      revMismatches = lib.concatMap (
        url:
        let
          have = gitInputs.${url}.rev or null;
        in
        lib.concatMap (
          r: lib.optional (have != null && r != have) "${url}: Cargo.toml pins ${r}, flake input is at ${have}"
        ) (manifestRevs url)
      ) (lib.attrNames gitInputs);

      # cargo-deny `sources`: allow exactly the git repositories that are flake inputs.
      allowGit = lib.concatMapStringsSep ", " (u: "\"${u}\"") (
        lib.unique (map (k: lib.head (lib.splitString "#" k)) (lib.attrNames gitInputs))
      );
      denyFile = builtins.toFile "deny.toml" (
        builtins.replaceStrings [ "allow-git = []" ] [ "allow-git = [ ${allowGit} ]" ] rootDeny
      );

      # `builtins.path` copies just that subtree into the store, so the slice's derivations depend
      # on the crates' contents only. Interpolating `self + "/crates/x"` directly would make the
      # whole-repository source path a derivation input: every commit anywhere in the repository
      # (a doc, a script) would change every derivation hash, rebuild every dependency, and the
      # binary cache would never hit across commits.
      pathOf = rel: builtins.path {
        path = self + "/${rel}";
        name = lib.replaceStrings [ "/" ] [ "-" ] rel;
      };

      src = pkgs.runCommand "${name}-src" { } ''
        mkdir -p $out/crates $out/vendor
        ${lib.concatMapStrings (m: "cp -r ${pathOf "crates/${m}"} $out/crates/${m}\n") members}
        ${lib.concatMapStrings (s: "cp -r ${inputs.${s}} $out/vendor/${s}\n") siblings}
        cp ${manifest} $out/Cargo.toml
        cp ${builtins.path { path = lockFile; name = "Cargo.lock"; }} $out/Cargo.lock
        cp ${pathOf "rust-toolchain.toml"} $out/rust-toolchain.toml
        cp ${denyFile} $out/deny.toml
        chmod -R u+w $out
      '';
    in
    assert
      revMismatches == [ ]
      || throw ''
        tas-nix-build: the workspace manifest and the flake disagree about a pinned git dependency:
          ${lib.concatStringsSep "\n  " revMismatches}
        Re-pin them together (flake.nix + flake.lock + nix/locks/*.Cargo.lock, scripts/pin-input.sh,
        scripts/gen-lock.sh) once the revision is on the dependency's default branch; the flake
        never pins an unmerged branch.'';
    mkCore {
      inherit name src lockFile bins gitInputs testSkip;
      denyConfig = denyFile;
      # Crane's dependency-only build replaces the source of EVERY package in the source tree
      # with an empty stub, so that only the dependency graph is built and cached. The pinned
      # siblings under vendor/ are path dependencies, so they were stubbed too: `hashtrinity`
      # compiled as an empty crate and `relayfold` then failed with E0432 "no `Coord` in the
      # root" (decision record F1; the pinned revisions are consistent, cargo builds them fine).
      # The siblings are third-party code pinned by rev and narHash, not our workspace, so the
      # dependency build gets them verbatim. A change to a sibling input rebuilds the
      # dependencies, which is correct.
      depsExtraArgs.extraDummyScript = ''
        rm -rf $out/vendor
        cp -r ${src}/vendor $out/vendor
        chmod -R u+w $out/vendor
      '';
      # `cargo fmt --all` also formats path dependencies (vendor/*); format only our members.
      fmtArgs = lib.concatMapStringsSep " " (m: "-p ${m}") members;
    };
}
