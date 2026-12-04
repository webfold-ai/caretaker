{ craneLib, lib, cmake, openssl, pkg-config }:

let
  manifest = builtins.fromTOML (builtins.readFile ../Cargo.toml);
  common = {
    pname = "freighter";
    version = manifest.workspace.package.version;
    src = lib.cleanSourceWith {
      src = craneLib.path ../.;
      filter = path: type:
        craneLib.filterCargoSources path type
        || lib.hasSuffix ".html" path
        || lib.hasSuffix ".sql" path;
    };
    nativeBuildInputs = [ cmake pkg-config ];
    buildInputs = [ openssl ];
    strictDeps = true;
    cargoExtraArgs = "-p freighter --locked --no-default-features --features filesystem-index-backend,cloudflare-auth-backend";
  };
in
craneLib.buildPackage (common // {
  cargoArtifacts = craneLib.buildDepsOnly common;
})
