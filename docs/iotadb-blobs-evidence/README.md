# docs/iotadb-blobs-evidence: what each file is

Receipts for `service.oci.blob_backend: iotadb` (IotaDbBlobBackend). Every receipt line names `oci=on|off storage=fs|iotadb`. Self-minted auth only (not the Cloudflare Access path); no production step.

| File | What it is |
| --- | --- |
| `provenance-iota.txt` | the sha256 of each binary, the tree and target directory it was built in, and the marker strings checked in it (the ON binary contains the iotaDB backend's strings, the OFF binary none; the OFF dependency tree is identical to main's) |
| `iota-off.out`, `iota-off.sh` | the 51-request matrix on main 154fd3f (= the P4 head binary) / this branch flag-off / this branch feature-off, with a positive control, and the item-182 proof on both OFF builds |
| `iota-drive.out`, `iota-drive.sh` | the acceptance run (attempt 3, the one cited): conformance and a 1 GiB push/pull in the order WARM-UP(fs) SUMM FS IOTADB IOTADB FS SUMM on one host with one layer file; restart durability against the real face with an empty-data-directory control; secret sampling with the face key among the patterns |
| `iota-gc.out`, `iota-gc.sh` | what DELETE does and does not do at the face, and the offline collector (run separately from the drive: see below) |
| `iota-drive-attempt1.out`, `iota-drive-attempt2.out` | **two failed attempts, kept because they are what happened.** Attempt 1: the iotadb column did not start: a systemd `LoadCredential` file is a root-owned 0440 file with an ACL and the backend (rightly) refuses a key file with group bits (`must not be readable by group or other`); the driver now copies the credential into a 0600 file in the unit's state directory. Attempt 2: the key minting step failed because a key file from my diagnostic run still existed, so Freighter presented a stale key and the face refused every push (the registry answered 500 on push and 404 on pull, and kept the staged bytes: the staging directory held 1025 MB). Both are driver bugs, not backend findings, and the fs and summ columns of those attempts are not cited. |
| `blobs-mutate-b.sh`, `blobs-mutate-b.out` | the mutation run on the merged tree: 19 mutants of the backend's checks, all red |

Why the GC receipt is separate: the drive's section 3 first pushed a second blob of the SAME digest as the durability section (the bench reuses its layer file), so its 256 MiB label was an 8 MiB layer, and a registry DELETE removes no bytes at the face at all (see `docs/OCI-IOTADB-BLOBS.md`, "Deleting, and getting the disk back"); `iota-gc.sh` re-did that section properly: a 256 MiB blob, a registry DELETE (the face still holds it), a second kept blob, a delete AT THE FACE, the collector with the server stopped.
