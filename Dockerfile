# syntax=docker/dockerfile:1.7
#
# spbench runtime image
# =====================
#
# Multi-stage musl/Alpine build. The Alpine convention: tiny base
# (~5MB), glibc-free, rust-musl toolchain for the binary, with C
# dependencies (`ring`, `openssl-sys` when present) compiled
# against musl via the `*-musl` Cargo features.
#
# Why Alpine vs distroless (which caretakers uses):
#   - spbench's release image is public on Docker Hub and people
#     will sometimes `docker run --rm spbench:latest spbench
#     bench --help`. Alpine ships /bin/sh + busybox so the
#     developer can poke around without needing `docker cp`.
#   - distroless (used by caretakers) is air-gapped-PCI-DSS-friendly
#     and is what we want for a Tier-0 daemon. Different posture.
#   - The shared shape — multi-stage builder + distroless-style
#     non-root runtime + cyclonedx SBOM at build — is the same as
#     caretakers's Dockerfile; only the base image differs by
#     intent.
#
# Build:
#   docker build -t spbench:latest --build-arg BINARY=spbench .
#   docker build -t spbench-runner:latest \
#       --build-arg BINARY=spbench-runner .
#
# Cross-compile hint: set TARGET=x86_64-unknown-linux-musl on the
# builder for any consumer who can ship a pre-cross-compiled binary.

ARG RUST_BUILDER_IMAGE=rust:1.88-alpine
ARG RUNTIME_IMAGE=alpine:3.20
ARG BINARY=spbench
ARG TARGET=x86_64-unknown-linux-musl

# ----------------------------------------------------------------------------
# Stage 1: builder
# ----------------------------------------------------------------------------
FROM ${RUST_BUILDER_IMAGE} AS builder

# musl + build deps. We deliberately avoid glibc-only system
# headers (`linux-libc-dev`) since the run image is musl too.
# The `sccache` + `cargo` are already in rust:alpine; we layer in
# only what we need at build.
RUN apk add --no-cache \
        build-base \
        pkgconfig \
        openssl-dev \
        openssl-libs-static \
        git \
        ca-certificates \
        linux-headers \
    && update-ca-certificates

WORKDIR /build

# Re-export target musl to satisfy `ring`, `openssl-sys` musl-aware
# features. Without it, ring falls back to its assembly backend on
# x86_64-alpine and produces a binary that requires a glibc-compat
# shim at runtime.
ENV CARGO_TARGET_DIR=/build/target
ENV CC_x86_64_unknown_linux_musl=musl-gcc
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc

# Pre-cache deps by writing a placeholder src tree.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main(){}' > src/main.rs && \
    cargo build --release --target ${TARGET} --locked && \
    rm -rf src target/${TARGET}/release/deps/spbench*

# Real source.
COPY . .

RUN cargo build --release --target ${TARGET} --locked --bin ${BINARY} && \
    cp target/${TARGET}/release/${BINARY} /usr/local/bin/${BINARY} && \
    strip /usr/local/bin/${BINARY}

# CycloneDX SBOM. The `--locked` propagates from the parent build.
RUN cargo install --locked cargo-cyclonedx --no-default-features || true
RUN if command -v cargo-cyclonedx >/dev/null; then \
        cargo cyclonedx -p ${BINARY} --format json \
            --target ${TARGET} \
            --override-filename "/usr/local/share/${BINARY}.cdx.json" || true; \
    fi

# ----------------------------------------------------------------------------
# Stage 2: runtime (musl/Alpine)
# ----------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime

# Minimal runtime set: tzdata (log timestamps), ca-certs (TLS),
# the binary itself, and the SBOM. No shell, no package manager
# in the actual prod image — wait, Alpine ships ash/busybox by
# default so `docker exec -it <ctr> sh` works. That's intentional
# for spbench, vs caretakers where we explicitly removed the shell.

RUN apk add --no-cache \
        ca-certificates \
        tzdata \
        libgcc \
    && update-ca-certificates

COPY --from=builder /usr/local/bin/${BINARY} /usr/local/bin/
COPY --from=builder /usr/local/share/*.cdx.json /usr/local/share/ 2>/dev/null || true

# A dedicated non-root user. The numeric UID/GID 65532 is the
# "nonroot" uid used by both distroless and many minimal images.
# Adjust if the workload expects a different uid.
RUN addgroup -g 65532 spbench 2>/dev/null || true; \
    adduser -u 65532 -G spbench -s /sbin/nologin -D spbench 2>/dev/null || true
USER 65532:65532

# Default entrypoint is the binary; consumers can override with
# `docker run --entrypoint sh spbench:latest`.
ENTRYPOINT ["/usr/local/bin/spbench"]
CMD ["--help"]

# ----------------------------------------------------------------------------
# OCI labels (ISO 27001 A.8.9 + SOC 2 CC7.1)
# ----------------------------------------------------------------------------
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown
ARG IMAGE_VERSION=dev

LABEL org.opencontainers.image.title="${BINARY}" \
      org.opencontainers.image.description="spbench — Ptyktos subsystem for benchmarking with deterministic simulation" \
      org.opencontainers.image.source="https://github.com/Ptyktos/spbench" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.vendor="Ptyktos" \
      org.opencontainers.image.base.image="alpine:3.20"
