# Build the Rust-native portal against the pinned Debian/glibc toolchain.
# The runtime intentionally uses the same pinned base while eliminating the
# musl/scratch startup crash observed by the hardened-container smoke test.
FROM rust:1.94.1-bookworm@sha256:4ec71e955e6c08aeb238885083222ddff79d82eb87654a96c76e38e94da1a53b AS builder
WORKDIR /workspace

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates binutils \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY backend-rust/Cargo.toml ./backend-rust/Cargo.toml
COPY backend-rust/src ./backend-rust/src
COPY portal-rust/Cargo.toml ./portal-rust/Cargo.toml
COPY portal-rust/src ./portal-rust/src
COPY portal-rust/assets ./portal-rust/assets
# Public-only config; no client secret or private key is embedded.
COPY portal/public/config.js ./portal/public/config.js

RUN cargo build --locked --release --package global-line-assessment-portal \
    && test -s target/release/global-line-assessment-portal \
    && readelf -l target/release/global-line-assessment-portal | grep -q "INTERP"

# Keep the runtime pinned and compatible with the GNU-linked executable.
FROM rust:1.94.1-bookworm@sha256:4ec71e955e6c08aeb238885083222ddff79d82eb87654a96c76e38e94da1a53b AS runtime

ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="Global Line Assessment Portal" \
      org.opencontainers.image.description="Hardened Rust service for Global Line enterprise security assessment" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.source="https://github.com/engmsa1-ai/cybersecurity-portfolio" \
      org.opencontainers.image.vendor="Global Line LTD"

COPY --from=builder --chown=10001:10001 \
    /workspace/target/release/global-line-assessment-portal \
    /usr/local/bin/global-line-assessment-portal

ENV PORTAL_BIND_ADDRESS=0.0.0.0 \
    PORTAL_PORT=8080 \
    RUST_LOG=info

USER 10001:10001
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/global-line-assessment-portal"]
