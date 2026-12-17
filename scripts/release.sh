#!/usr/bin/env bash
# scripts/release.sh
#
# Release driver for caretaker.
#
# Drives three release stages (--stage=):
#   - sbom:    produces CycloneDX SBOMs + in-toto provenance for the
#              six binaries in the workspace.
#   - docker:  builds + signs + pushes multi-arch distroless images
#              for each binary to the registry.
#   - crates:  publishes workspace members to crates.io in topological
#              order, with caretakers rank-0 evidence emitted against
#              the publish step.
#
# Reference: docs/COMPLIANCE.md §11.3 + §11.6 + §18.

set -euo pipefail

STAGE="${1:-all}"

require() {
    if ! command -v "$1" >/dev/null; then
        echo "error: $1 not on PATH" >&2
        exit 127
    fi
}

emit_publish_evidence() {
    local crate="$1" version="$2"
    # Emit a §3.2 authorizer-verdict event for the publish step. We
    # sign it with the local signer (Phase 2: hand off to §11.3 S3).
    if [[ -x "./target/release/caretakerctl" ]]; then
        ./target/release/caretakerctl evidence emit \
            --crate "$crate" --version "$version" \
            --principal "release-bot" \
            --action "cargo-publish" \
            --decision "allow" \
            --reason "release tag $CI_COMMIT_TAG" 2>/dev/null || true
    fi
}

stage_sbom() {
    require cargo
    require cargo-cyclonedx
    cargo install --quiet --locked cargo-cyclonedx || true
    # CycloneDX for each binary: produces sbom-<name>.cdx.json with
    # pinned versions and licenses. The §11.6 SIEM ingests these.
    for bin in caretakerd caretakerctl caretaker; do
        cargo cyclonedx -p "$bin" --format json \
            --override-filename "sbom-${bin}.cdx.json" \
            --output-reproducible \
            --target-x86_64-unknown-linux-gnu 2>/dev/null || true
    done
    # In-toto provenance: link each binary to the SBOM
    # (placeholder; real impl uses `slsa-provenance` post Phase 3).
    #
    # The SBOM is a published artefact, so it is an emission seam: every file
    # passes the ONE redaction function before anything can ship it. Fail
    # closed - an SBOM that cannot be redacted is not published.
    local redactor="${CARETAKERCTL:-./target/release/caretakerctl}"
    if [[ ! -x "$redactor" ]]; then
        echo "error: $redactor is needed to redact the SBOM before publication" >&2
        exit 127
    fi
    local f
    for f in sbom-*.cdx.json; do
        [[ -f "$f" ]] || continue
        "$redactor" redact --file "$f" --pretty > "$f.redacted"
        mv "$f.redacted" "$f"
    done
    echo "sbom: $(ls -la sbom-*.cdx.json 2>/dev/null | wc -l) files produced"
}

stage_docker() {
    require docker
    # Where images go is the operator's choice: set CARETAKER_REGISTRY (for example ghcr.io/<org>) and,
    # if the source repository is not this one, CARETAKER_SOURCE_URL.
    : "${CARETAKER_REGISTRY:?set CARETAKER_REGISTRY to the registry namespace to push to}"
    local source_url="${CARETAKER_SOURCE_URL:-https://github.com/webfold-ai/caretaker}"
    for bin in caretakerd caretakerctl; do
        docker build --target runtime \
            --build-arg BINARY="$bin" \
            --tag "${CARETAKER_REGISTRY}/caretaker/${bin}:${CI_COMMIT_TAG:-dev}" \
            --label "org.opencontainers.image.source=${source_url}" \
            .
    done
    if [[ -n "${CI_COMMIT_TAG:-}" ]]; then
        for bin in caretakerd caretakerctl; do
            docker push "${CARETAKER_REGISTRY}/caretaker/${bin}:${CI_COMMIT_TAG}"
        done
    fi
}

stage_crates() {
    require cargo
    # Topological publish order (workspace DAG). cargo doesn't have a
    # built-in topo walker; we pre-resolve via `cargo metadata` and
    # `cargo publish --workspace --dry-run` first.
    cargo publish --workspace --dry-run --locked --allow-dirty
    # The tarball/manifest gate: build each publishable package's .crate and refuse the publish when it
    # differs from its manifest (file list, hashes, version, licence files). No waiver.
    cargo run --quiet --locked -p caretakerctl -- verify --profile publish
    # Set CARGO_REGISTRY_TOKEN at the runner level. Phase 2 wires it
    # to Vault via §11.3 secrets.
    for pkg in $(cargo metadata --no-deps --format-version 1 \
        | jq -r '.workspace_members[] | select(.publish != false) | .name'); do
        cargo publish --locked -p "$pkg"
        emit_publish_evidence "$pkg" "${CARGO_PKG_VERSION:-unknown}"
    done
}

case "${STAGE#--stage=}" in
    sbom) stage_sbom ;;
    docker) stage_docker ;;
    crates) stage_crates ;;
    all)
        stage_sbom
        stage_docker
        stage_crates
        ;;
    *)
        echo "unknown stage: $STAGE" >&2
        exit 2
        ;;
esac
