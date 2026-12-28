# Build from the repository root after: cargo generate-lockfile
# docker build --file backend-rust/Dockerfile .
FROM rust:1-bookworm AS builder
WORKDIR /workspace

COPY Cargo.toml Cargo.lock ./
COPY backend-rust/Cargo.toml ./backend-rust/Cargo.toml
COPY backend-rust/src ./backend-rust/src

RUN cargo build --locked --release --package global-line-assessment-api

FROM debian:trixie-slim AS runtime

RUN apt-get update \
    && apt-get upgrade --yes --no-install-recommends \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --home-dir /nonexistent \
       --shell /usr/sbin/nologin app

ENV API_BIND_ADDRESS=0.0.0.0 \
    API_PORT=8080

WORKDIR /app
COPY --from=builder --chown=10001:10001 /workspace/target/release/global-line-assessment-api /usr/local/bin/global-line-assessment-api

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/global-line-assessment-api"]
