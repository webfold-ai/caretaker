# One toolchain definition, read from the repo's own rust-toolchain.toml so the Nix build and a
# developer's rustup can never disagree about the compiler version. rust-overlay verifies every
# component against hashes stored in its (locked) repository; evaluation is pure.
#
#   { pkgs, self }                 hosting-runtime: <self>/rust-toolchain.toml
#   { pkgs, file }                 another repository's toolchain file
#   { pkgs, channel = "1.99.0"; }  no file: an explicit channel (must be a released version or "stable")
#
# `channel = "stable"` resolves to the newest stable in the *locked* rust-overlay, so it is still
# reproducible (the lock moves it, not the clock) but it moves when the lock is updated; pin an
# exact version in rust-toolchain.toml for anything that is shipped.
{
  pkgs,
  self ? null,
  file ? (if self == null then null else self + "/rust-toolchain.toml"),
  channel ? null,
}:
let
  fromFile =
    if file != null && builtins.pathExists file then
      (builtins.fromTOML (builtins.readFile file)).toolchain.channel
    else
      null;
  chosen =
    if channel != null then
      channel
    else if fromFile != null then
      fromFile
    else
      throw "tas-nix-build: no Rust toolchain: add a rust-toolchain.toml (channel = \"1.99.0\") or pass rustChannel";
  base =
    if chosen == "stable" then
      pkgs.rust-bin.stable.latest
    else if builtins.match "[0-9]+\\.[0-9]+(\\.[0-9]+)?" chosen != null then
      pkgs.rust-bin.stable.${chosen}
    else
      throw "tas-nix-build: toolchain channel '${chosen}' is not a stable release (only X.Y.Z and \"stable\" are supported; nightly toolchains are not reproducible by version alone)";
  # Reproducible build toolchain: only what the gates need. rust-src / rust-analyzer are
  # developer conveniences and stay out of the build closure.
  build = base.minimal.override {
    extensions = [
      "clippy"
      "rustfmt"
    ];
  };
in
{
  channel = chosen;
  inherit build;
}
