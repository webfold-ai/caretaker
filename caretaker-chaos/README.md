# caretaker-chaos

A Toxiproxy-shape TCP chaos proxy with a REST control plane, plus fault kinds that act on docker, Proxmox VE,
LXD, Kubernetes, Spin, arcbox and local processes. Merged into caretaker from `webfold-ai/faultbox` with its history
(`git log --follow` reaches it).

```text
faultbox serve --listen 127.0.0.1:8474
faultbox proxy-add db --listen 127.0.0.1:15432 --upstream 10.0.0.5:5432
faultbox toxic-add db --type latency --attr latency=200 --attr jitter=50
faultbox chaos slow-db --toxic-kind reset_peer --stream 0.3 --duration 30      # picks a proxy, removes the toxic after 30 s
```

| Module | What it is |
|---|---|
| `proxy` | the data plane: latency, jitter, bandwidth, reset_peer, timeout, slow_close |
| `api` | toxiproxy-compatible REST (`/proxies`, `/proxies/:name/toxics`) |
| `auth` | bearer tokens stored as HMAC-SHA256 digests (`faultbox-seal-token` makes entries) |
| `kinds` | docker, pve, lxc, k8s, spin, arcbox, chaosmonkey, microsandboxes, wasm (`kinds::fire`) |
| `targets` | round-robin / random choice among registered proxies |
| `overwatch` | the control plane over any async byte stream |

Differences from the imported faultbox, and why, are listed in the pull request that merged it. Bearer auth turns on
when `FAULTBOX_KEYS_PATH` and `FAULTBOX_SEED` are set; otherwise the server warns that it is unauthenticated.
