# Diagnostic glibc build: isolate the recurring SIGSEGV from the musl/Alpine runtime.
# Keep the pinned builder image as the temporary runtime until the ABI experiment is conclusive.
FROM rust:1.94.1-bookworm@sha256:4ec71e955e6c08aeb238885083222ddff79d82eb87654a96c76e38e94da1a53b AS builder
WORKDIR /workspace

COPY Cargo.toml Cargo.lock ./
COPY backend-rust/Cargo.toml ./backend-rust/Cargo.toml
COPY backend-rust/src ./backend-rust/src
COPY portal-rust/Cargo.toml ./portal-rust/Cargo.toml
COPY portal-rust/src ./portal-rust/src
COPY portal-rust/assets ./portal-rust/assets
# The validator binary embeds this public-only config at compile time.
# It contains no client secret or private key; keep it in the build stage only.
COPY portal/public/config.js ./portal/public/config.js

RUN cargo build --locked --release --package global-line-assessment-portal \
    && test -s target/release/global-line-assessment-portal \
    && ldd target/release/global-line-assessment-portal | grep -q 'libc.so'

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
    RUST_LOG=info \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

USER 10001:10001
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/global-line-assessment-portal"]
