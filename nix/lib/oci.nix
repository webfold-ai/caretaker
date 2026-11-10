# Reproducible OCI image output. `buildLayeredImage` produces a deterministic docker-archive
# (fixed `created`, sorted tar, layers split by closure popularity); `layout` converts it with
# skopeo to an OCI image layout so the manifest digest the registry will serve is known
# *before* any push. That digest is what saga's `BuildOutput.digest` and sandbox-oci's
# `Reference@sha256:` carry. The image holds the binary and its runtime closure only: no shell,
# no package manager, non-root user, no toolchain.
{ pkgs, lib }:
{
  image =
    {
      name,
      package,
      exe,
      extraContents ? [ ],
      user ? "65532:65532",
      labels ? { },
    }:
    let
      archive = pkgs.dockerTools.buildLayeredImage {
        inherit name;
        tag = "nix";
        contents = [ package ] ++ extraContents;
        maxLayers = 8;
        # nixpkgs default `created` is the epoch, which keeps the image byte-reproducible. Never
        # set it to "now": that would make every build a different image.
        config = {
          Entrypoint = [ "/bin/${exe}" ];
          User = user;
          Labels = {
            "org.opencontainers.image.licenses" = "AGPL-3.0-or-later";
            "org.opencontainers.image.title" = name;
            "cloud.tasmanian.build" = "tas-nix-build";
          } // labels;
        };
      };
      layout = pkgs.runCommand "${name}-oci-layout" { nativeBuildInputs = [ pkgs.skopeo ]; } ''
        mkdir -p $out scratch
        # skopeo spools the archive into a temp dir; the sandbox has no /var/tmp.
        skopeo --tmpdir "$PWD/scratch" --insecure-policy copy docker-archive:${archive} oci:$out:latest
      '';
    in
    {
      inherit archive layout;
    };
}
