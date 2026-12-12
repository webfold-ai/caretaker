{ craneLib, lib, cmake, openssl, pkg-config }:

# freighter is a member of the caretaker workspace (freighter/ in webfold-ai/caretaker): the source
# root is the repository root, so cargo sees the workspace manifest and the one Cargo.lock; only the
# freighter package is built (-p freighter), with the workspace profile `freighter-release`.
let
  manifest = builtins.fromTOML (builtins.readFile ../crates/freighter/Cargo.toml);
  common = {
    pname = "freighter";
    version = manifest.package.version;
    src = lib.cleanSourceWith {
      src = craneLib.path ../..;
      filter = path: type:
        craneLib.filterCargoSources path type
        || lib.hasSuffix ".html" path
        || lib.hasSuffix ".sql" path;
    };
    nativeBuildInputs = [ cmake pkg-config ];
    buildInputs = [ openssl ];
    strictDeps = true;
    CARGO_PROFILE = "freighter-release";
    cargoExtraArgs = "-p freighter --locked --no-default-features --features filesystem-index-backend,ory-auth-backend";
  };
in
craneLib.buildPackage (common // {
  cargoArtifacts = craneLib.buildDepsOnly common;
})
