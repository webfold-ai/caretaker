# Build context: the caretaker repository root (freighter/ is a member of the caretaker workspace):
#   docker build --file freighter/docker/Dockerfile --tag freighter .
FROM rust:1-trixie as builder
WORKDIR /usr/src/caretaker

# cargo reads every workspace member's manifest, so the whole workspace is the build context.
COPY . .

RUN cargo install --locked --profile freighter-release --path freighter/crates/freighter --features filesystem-index-backend --features ory-auth-backend

FROM debian:trixie-slim
COPY --from=builder /usr/local/cargo/bin/freighter /usr/local/bin/freighter

RUN apt-get update \
  && apt-get install -y gettext-base ca-certificates \
  && rm -rf /var/lib/apt/lists/*

RUN update-ca-certificates

COPY freighter/docker/entrypoint.sh .
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Create file so it can be written in entrypoint
RUN touch config.yaml && chown nobody:nogroup config.yaml

USER nobody:nogroup

ENTRYPOINT ["/entrypoint.sh"]
