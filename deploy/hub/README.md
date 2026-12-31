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

Verify source and exported content together before editing PUBLICATIONS, a JSON string of up to 12 entries. The mapping is trusted operator input. This endpoint reads existing snapshots and does not automate exports. Both main and the configured hash select that exact release. Search, refs and recursive root trees are supported. Use a dedicated HTTPS origin for HF_ENDPOINT, a product Bearer token for HF_TOKEN and a separate HF_HOME per identity and origin. Revocation cannot erase files already cached by clients.

To run the local SDK tests, see the product gateway section of iotaDB edge/lorelake-r2/HUB.md. Before rollout repeat them against a staging authority with an allowed account, a revoked token and a different tenant.
