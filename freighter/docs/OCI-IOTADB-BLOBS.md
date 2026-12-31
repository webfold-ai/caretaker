# OCI blob bytes in iotaDB (`service.oci.blob_backend: iotadb`)

The OCI surface keeps its blob BYTES on the local disk by default (`blob_backend: fs`, the behaviour of every earlier phase). With `blob_backend: iotadb` the bytes
of committed blobs live in iotaDB's native content-addressed blob face instead. Everything else is unchanged: the registry metadata (repositories, tags, manifests,
upload sessions) is still RocksDB under `service.oci.data_dir`, and the proxy cache of `proxy_file` (P4) keeps its own store on the local disk whatever this key says.

```yaml
service:
  oci:
    enabled: true
    data_dir: <registry data directory>
    blob_backend: iotadb                       # default: fs
    iotadb_blob_url: http://127.0.0.1:9000     # the blob face listener; https, or http on a loopback address only
    iotadb_blob_key_file: <key file>   # a kleis key, scope iotadb:access; an owner-only (0600) regular file owned by the service user
```

A named key without `enabled`, `iotadb_blob_url` or `iotadb_blob_key_file` with the default backend, and `blob_backend: iotadb` without both, stop startup with a named
reason. A key file that is not an owner-only regular file (a symlink, group- or world-readable) stops startup; the message never contains the key.

## What the face side needs

An `iotadb-server` of iotaDB main 33ca3fa9 or later (the contract is `docs/BLOB.md` there) with `IOTADB_BLOB_PORT` set, `IOTADB_DATA_DIR`, and the kleis credential store
(`IOTADB_KLEIS_DIR`, `IOTADB_AUTH_TENANT`). The key is minted with that build's `iotadb-mint-key <kleis-dir> <tenant> <name> <out-file>` while the server is stopped, and goes to
Freighter as a file, never as a command-line argument or an environment variable. **A systemd `LoadCredential=` file is not accepted as it is**: systemd shows it as a root-owned `0440` file with an ACL for the
service user, and the backend refuses any key file with group or other permission bits (found on the first staging attempt: the registry refused to start with `must not be readable by group or other`). Copy it into a 0600 file the
service user owns before the service starts, for example `LoadCredential=iotadb-blob-key:<key file>` plus
`ExecStartPre=/bin/sh -c 'umask 077; cat $CREDENTIALS_DIRECTORY/iotadb-blob-key > %S/freighter/iotadb-blob.key'` and `iotadb_blob_key_file: <key file>` (this is what the staging driver does).

## How a blob maps onto the face

- Name `oci/blobs/sha256-<64 hex>`. The face names blobs by SHA-256; a **sha512 blob has no home** there: a push that closes with a `sha512:` digest is refused with `400 DIGEST_INVALID`
  (on `fs` it is stored). `crates/freighter-server/tests/oci_blob_backends.rs` exercises both backends.
- **Uploads are staged on the local disk** under `<data_dir>/blob-staging` (an OCI chunked upload is a sequence of PATCH requests with a running digest; the face takes a blob in one request).
  **Commit** checks the client digest locally, streams one `PUT` with `Content-Length` and `X-Content-Sha256`, then checks the stored size with `HEAD`.
  It checks any digest or ETag supplied by the face and hashes a complete `GET` before removing the staged file. A false `201`, missing object, short or long response,
  or wrong hash fails the commit. The registry publishes no membership for that upload.
- **Reads always verify SHA-256.** The OCI digest is the trust anchor. The face's headers and its own chunk checks cannot establish that a response contains the requested object.
  Opening a blob validates the `GET` response status and size and hashes the full body into an anonymous file under the staging directory. The registry serves that same descriptor only after verification.
  This includes zero-length blobs and range requests. A partial response cannot establish a whole-object digest. Metadata-only requests do not fetch blob bytes.
- **Cost** is one extra `HEAD` and one full download per successful upload. Each pull, even a small range, requires a full download before the first response byte and
  temporary disk space equal to the blob size for the lifetime of the read. Budget for concurrent reads as well as staged uploads. Memory use is bounded by streaming buffers.
  The staging filesystem and registry host must be trusted. Verification detects corrupt responses but cannot guarantee the face retains data after a successful read-back.
- A cross-repository mount is registry metadata and needs nothing from the face.

### Verification measurements

In a standalone Freighter comparison on the build box on 2026-12-21, an 8 MiB layer against the loopback test face took 303, 301 and 318 ms to read on `990f765` and 390, 386 and 401 ms with verification.
One commit of the same staged bytes took 88 ms before and 487 ms after. These are unoptimized test builds including the mock's hashing and copies. They measure the
cost of the standalone fixture only. Caretaker uses its own lockfile. Verification is mandatory because the face can supply matching headers with a different body.

In a separate disposable `iotadb-server` fixture at `1c907ef9`, a 400,000-byte upload read back intact. Flipping the first byte of the first stored chunk
(identified by matching its contents to the upload) left the GET status at 200 but ended the connection with zero body bytes. With the server's
`blob-skip-reverify` mutant, the same GET delivered all 400,000 bytes with that byte changed. The server rechecks chunks at this revision.
Freighter still verifies the complete object independently before sending headers to a client.

## Failure behaviour (what a client sees)

- **Storage credential refused.** A face `401` or `403` produces `403 DENIED` with the fixed message `blob backend rejected the credential`.
  Match the `X-Request-Id` header to the error detail and server log. This concerns the registry's storage credential. The client receives no authentication challenge.
- **Storage unreachable.** A connection failure produces `503` with `blob backend unreachable`. Other face failures and corrupt responses are server errors.
  The backend never includes the face's response text, URL or key in these errors.
- **Startup does not contact the face.** The address and the key file are validated, no request is made, so Freighter and the face can start in either order. The cost: a wrong key or a wrong
  address is found by the first request that needs a blob, not at startup; watch the warning.
- **Retrying a chunked upload.** If the face fails during commit or the digest mismatches, the session retains the bytes acknowledged by `PATCH`.
  Resuming truncates the staged file to the last acknowledged offset. Retry the final `PUT` on the same session and resend any bytes sent only in the failed `PUT`.
  A failed single-shot upload has no session to resume. Retry it in full.
- **Disk bound of the staging directory.** Staged bytes are removed on a successful commit and on `DELETE` of the upload. An upload a client starts and never finishes (or whose finish failed and
  is never retried) keeps its staged bytes until the client deletes the session or an operator removes the file: Freighter mounts no purge task or endpoint (the lifted purge exists, with a
  24 h upload expiry in its default options, but nothing runs it), so nothing expires them. This is the same as on the `fs` backend today. Include open uploads and all in-flight read snapshots in the disk budget.
- **A staged upload cut shorter than the offset the registry acknowledged** (a lost or truncated staging file) is a `500` that names the disagreement in the log, not a `416`: the registry lost bytes it
  had acknowledged, which is its failure and not the client's. The upload never becomes a blob.

## Deleting, and getting the disk back

**Freighter never deletes blob bytes, on either backend.** A registry `DELETE` of a blob drops the repository's membership and keeps the bytes (they may be shared with another repository); the lifted purge that would delete unreferenced blobs
is not mounted. So a `DELETE` through the registry changes nothing at the face (measured: the face still answered `200` for the blob after the registry's `202`, and the collector's dry run found nothing to remove). The disk comes back
only when an operator deletes the NAME at the face (`DELETE /blob/<name>` there, with the key) and then runs the face's offline collector with the server STOPPED: `iotadb-blob-gc <IOTADB_DATA_DIR> --dry-run`, then again with
`--expect-removed N` from the dry run (`docs/BLOB.md` in iotaDB lists what it refuses: for example a store whose journal names no blob at all). Measured on staging: after the operator's delete at the face the data directory was still 266 MB;
the collector removed 209 files (208 chunks, 268,435,456 bytes) and left 9 MB. Freighter has no part in it.

## Limits, stated

One face listener per iotaDB data directory, no replication; no TLS between Freighter and a loopback face (use `https://` for anything else); the face has no resumable sessions, so a transfer that fails
mid-PUT is pushed again from the staged file; a blob removed before its snapshot is complete can fail the transfer; the metadata (RocksDB) stays on the local disk, so a lost
`data_dir` loses the repositories and tags while the face still holds the bytes; the face's `iotadb:access` scope is not per-repository.
