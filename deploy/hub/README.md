# Private model endpoint

Enable Freighter OCI and bind FREIGHTER to a private service forwarding the original Bearer header and HEAD method to Freighter. Require a successful pull check and matching Docker-Content-Digest for the same repository. The filesystem backend accepts any registered user for pulls. To restrict each release, set MODEL_GRANTS as a Worker secret containing JSON like the following. Use lower-case SHA-256 of the raw high-entropy Freighter token without a Bearer prefix or newline.

```json
{"team/tiny@<64-hex-lorelake-revision>":["<64-hex-token-hash>"]}
```

Use this PUBLICATIONS shape with the verified OCI digest and corresponding published Lorelake model revision.

```json
[{"id":"team/tiny","manifest":"sha256:<64-hex-oci-digest>","sha":"<64-hex-lorelake-revision>"}]
```

## Setup

Run from deploy/hub with a checkout containing the gateway from webfold-ai/iotadb PR 72. The script verifies the shared module checksum before staging it.

```sh
sh prepare.sh /absolute/path/to/iotadb/edge/lorelake-r2
wrangler deploy --dry-run
```

Bind LORELAKE to the private read-v1 Worker. Set HUB_READER as a secret matching IOTADB_HUB_TOKEN. Keep the operator credential out of this deployment. Service names in wrangler.toml are examples. No public route or publication is enabled by default.

Verify source and exported content together before editing PUBLICATIONS, a JSON string of up to 10,000 entries subject to Worker configuration size. The mapping is trusted operator input. This endpoint reads existing snapshots and does not automate exports. Both main and the configured hash select that exact release. Search, refs and recursive root trees are supported. Use a dedicated HTTPS origin for HF_ENDPOINT, a product Bearer token for HF_TOKEN and a separate HF_HOME per identity and origin. Revocation cannot erase files already cached by clients.

To run the local SDK tests, see the product gateway section of iotaDB edge/lorelake-r2/HUB.md. Before rollout repeat them against a staging authority with an allowed account, a revoked token and a different tenant.

## Optional native Hub

For writes, Xet, LFS, or pinned upstream imports see [native setup](https://github.com/webfold-ai/iotadb/blob/bench/lorelake-hub-proxy/edge/lorelake-r2/NATIVE-HUB.md). Replace sha with `"native":true` and keep the other access fields. For a Workers-only deployment bind NATIVE_HUB and XET_ISSUER to the same [Wirefold artifact Worker](https://github.com/webfold-ai/iotadb/blob/bench/lorelake-hub-proxy/edge/lorelake-r2/ARTIFACTS.md). Its Xet codec runs without a Python service. Keep issuer routes private and scope each backing store to one repository. The read-only edge setup above is unchanged. Pagination checks up to 12 candidate entries per request.
Use team/tiny@native in MODEL_GRANTS for a native repository. A separate NATIVE_GRANTS writer mapping is required to publish. OCI pull permission alone never grants a Hub write.


New native model repositories can explicitly choose `nativeKind: "model"` with `native: true` and model-scoped Kleis read/write keys in the native iotaDB server from PR 71. Existing dataset-backed native models are unchanged. No automatic migration. For Xet in the new namespace set XET_NATIVE_KIND=model on this gateway and IOTADB_HUB_KIND=models and IOTADB_XET_KIND=models on the dedicated artifact Worker. The default keeps legacy dataset issuers off model routes. The existing OCI pull and writer grants still apply.

## Git smart HTTP and Xet

For clone, fetch and push, bind GIT_TRANSPORT to a private Git smart HTTP
service and provision GIT_GRANTS in the same per-entry reader/writers shape
as NATIVE_GRANTS. Only enable this for an authorized forge repository.
Receive-pack also requires the corresponding Hub writer permission. Keep
branch protection and per-ref policy in the forge. Git credentials stay
server-side. Use a Git credential helper that supplies the product Bearer
header. The forge owns Git refs. Pushing a Git ref does not publish a Hub
snapshot. Existing LFS batch requests continue through the Hub.

On a dedicated artifact Worker set IOTADB_XET_DEDUP=repository to enable
cross-session discovery for authorized writers. See the [storage and
verification guide](https://github.com/webfold-ai/iotadb/blob/bench/lorelake-hub-proxy/edge/lorelake-r2/ARTIFACTS.md)
for quotas, retention and limits.
