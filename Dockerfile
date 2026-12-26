# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src

# Limit cargo build jobs to 1 so container builds do not OOM on low-RAM hosts.
RUN cargo build --release --locked -j 1

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home appuser

COPY --from=builder /app/target/release/n8n-webhook-proxy /usr/local/bin/n8n-webhook-proxy

USER appuser
ENV PORT=8787
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/n8n-webhook-proxy"]
