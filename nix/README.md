# Managed Freighter deployment

Use the deployment repository's locked Crane toolchain to import `package.nix`
with `pkgs.callPackage ./package.nix { inherit craneLib; }`. Import `module.nix` into the managed NixOS deployment and
set `services.webfold-freighter.package` to that result. The selected backends
use the filesystem index and our own authentication (`ory-auth-backend`: Bearer tokens from auth.webfold.ai, verified against its JWKS). Publishing needs a token whose subject is in `auth_publish_subjects`.

Set `credentialUnit` and `credentialFile` to the enrolled configuration
producer and its protected runtime output. The rendered YAML is a systemd
credential. Keep its values out of Git, Nix evaluation and logs. Point
`index_path` at `/var/lib/webfold-freighter/index` and bind the service and
metrics addresses to loopback. The service starts with `--private-registry`
and refuses either a non-loopback listener or disabled authentication.
The managed private ingress owns TLS and the
registry routes. Bind the published download and API URLs to that registry
origin.

Stage the registry with its own origin, backing state and storage bucket,
credential scope and authentication audience. Promote the same built package
with independent production bindings. Before promotion, check the actual
`/healthcheck` endpoint and use a dedicated Cargo client to publish, resolve
and download a fixture crate over the private ingress. Verify a credential
from the other environment cannot publish or access private fixture content.
Restart and verify index and download durability. Record the package digest,
deployed revision and rollback targets.
