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
      # Directories (absolute paths) that exist in the image, owned by `user` and mode 0750: a
      # service that writes state needs its data directory to be writable by the non-root user, and
      # a volume mounted over a path that is absent from the image is created root-owned.
      dirs ? [ ],
      # Environment the container starts with (`{ NAME = "value"; }`). Defaults, not secrets.
      env ? { },
      # Ports the image documents, as "6881/tcp" strings. Documentation only: it publishes nothing.
      ports ? [ ],
    }:
    let
      archive = pkgs.dockerTools.buildLayeredImage {
        inherit name;
        tag = "nix";
        contents = [ package ] ++ extraContents;
        maxLayers = 8;
        # Created and chowned in a fakeroot, so the image needs no root at build time and the
        # directories are owned by the runtime user inside the image.
        fakeRootCommands = lib.concatMapStringsSep "\n" (d: ''
          mkdir -p .${d}
          chown ${user} .${d}
          chmod 0750 .${d}
        '') dirs;
        # nixpkgs default `created` is the epoch, which keeps the image byte-reproducible. Never
        # set it to "now": that would make every build a different image.
        config = {
          Entrypoint = [ "/bin/${exe}" ];
          User = user;
          Env = lib.mapAttrsToList (k: v: "${k}=${v}") env;
          ExposedPorts = lib.genAttrs ports (_: { });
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
