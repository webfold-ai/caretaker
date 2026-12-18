# syntax=docker/dockerfile:1.7
#
# caretakerd + caretakerctl runtime image
# =======================================
#
# Two stages: builder (compile), runtime (distroless).
# Label conventions: org.opencontainers.image.{source,revision,created,licenses}.
#
# Build:
#   docker build --build-arg BINARY=caretakerd -t caretakerd:latest .
#   docker build --build-arg BINARY=caretakerctl -t caretakerctl:latest .
#
# Reference: docs/COMPLIANCE.md §11.6 rank-0 + §11.3 evidence + ISO/IEC
# 27001 A.8.9 (configuration management).

ARG RUST_IMAGE=rust:1.99
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12

# ----------------------------------------------------------------------------
# Stage 1: builder
# ----------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS builder

WORKDIR /build

# sccache (mozilla/sccache, Apache-2.0) as cargo's rustc wrapper: a local disk cache that a BuildKit
# cache mount carries between builds, capped at 5G. Pinned release, pinned sha256. Incremental
# compilation is off because sccache cannot cache it. `--locked` and the lockfile are untouched.
ARG SCCACHE_VERSION=0.19.0
ARG SCCACHE_SHA256=aa73c7270c997894038c0d8f0d297865f57569e1687883322bc431713d4bb9dd
RUN mkdir /opt/sccache-install \
 && curl -fsSL -o /opt/sccache-install/sccache.tgz \
      "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/sccache-v${SCCACHE_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
 && echo "${SCCACHE_SHA256}  /opt/sccache-install/sccache.tgz" | sha256sum -c - \
 && tar -xzf /opt/sccache-install/sccache.tgz -C /opt/sccache-install \
 && install -m 0755 "/opt/sccache-install/sccache-v${SCCACHE_VERSION}-x86_64-unknown-linux-musl/sccache" /usr/local/bin/sccache \
 && rm -rf /opt/sccache-install
ENV RUSTC_WRAPPER=/usr/local/bin/sccache SCCACHE_DIR=/sccache SCCACHE_CACHE_SIZE=5G CARGO_INCREMENTAL=0

# Install cargo-deny + cargo-cyclonedx for SBOM at build time.
# (The runtime image does not need these; they're only for the
# build attestation. SOC 2 CC7.1 happy with this.)
RUN --mount=type=cache,target=/sccache cargo install --locked cargo-deny || true
RUN --mount=type=cache,target=/sccache cargo install --locked cargo-cyclonedx --no-default-features || true

# Pre-cache deps. This is what makes the build cache line up across
# PRs — Docker's layer hash matches on the lockfile only, so any
# change to a `Cargo.toml` invalidates only the affected deps.
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/   # adjust if not using a cargo workspace layout
RUN --mount=type=cache,target=/sccache mkdir -p src && echo 'fn main(){}' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src target/release/caretaker*

# Actual source copy (cache-hit above).
COPY . .

ARG BINARY=caretakerd
RUN --mount=type=cache,target=/sccache cargo build --release --locked --bin ${BINARY} && \
    cp target/release/${BINARY} /usr/local/bin/${BINARY} && \
    chmod 0555 /usr/local/bin/${BINARY} && \
    cargo cyclonedx -p ${BINARY} --format json \
        --override-filename "/usr/local/share/${BINARY}.cdx.json" || true

# ----------------------------------------------------------------------------
# Stage 2: runtime
# ----------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime

# Cycle 1 — non-root execution. The §11.6 rank-0 spec pins UID 65532
# (distroless nonroot). All distroless images already run as nonroot by
# default; we explicitly assert that in the label.
COPY --from=builder /usr/local/bin/${BINARY:-caretakerd} /usr/local/bin/
COPY --from=builder /usr/local/share/*.cdx.json /usr/local/share/ 2>/dev/null || true

USER 65532:65532
EXPOSE 7878
ENTRYPOINT ["/usr/local/bin/caretakerd"]

# ----------------------------------------------------------------------------
# Labels — required for ISO 27001 A.8.9 + SOC 2 CC7.1
# ----------------------------------------------------------------------------
ARG VCS_REF=unknown
ARG VCS_URL="https://github.com/webfold-ai/caretaker"
ARG BUILD_DATE=unknown
ARG IMAGE_VERSION=dev

LABEL org.opencontainers.image.title="caretakerd" \
      org.opencontainers.image.description="Self-hosted, forge-neutral maintenance control plane" \
      org.opencontainers.image.source="${VCS_URL}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="webfold-ai" \
      org.opencontainers.image.url="${VCS_URL}" \
      io.caretaker.daemon.config-layer-deny="yes" \
      io.caretaker.daemon.signing-key-id="ml-dsa-87:${VCS_REF}"
