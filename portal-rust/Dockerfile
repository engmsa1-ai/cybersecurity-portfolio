# Build the Rust-native, server-rendered portal as a static musl executable.
# Run from the repository root after the workspace lockfile has been generated.
FROM rust:1.94.1-bookworm@sha256:4ec71e955e6c08aeb238885083222ddff79d82eb87654a96c76e38e94da1a53b AS builder
WORKDIR /workspace

RUN apt-get update \
    && apt-get install --yes --no-install-recommends build-essential musl-tools ca-certificates binutils \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl

COPY Cargo.toml Cargo.lock ./
COPY backend-rust/Cargo.toml ./backend-rust/Cargo.toml
COPY backend-rust/src ./backend-rust/src
COPY portal-rust/Cargo.toml ./portal-rust/Cargo.toml
COPY portal-rust/src ./portal-rust/src
COPY portal-rust/assets ./portal-rust/assets
# The validator binary embeds this public-only config at compile time.
# It contains no client secret or private key; keep it in the build stage only.
COPY portal/public/config.js ./portal/public/config.js

ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-static"

RUN cargo build --locked --release --package global-line-assessment-portal \
      --target x86_64-unknown-linux-musl \
    && test -s target/x86_64-unknown-linux-musl/release/global-line-assessment-portal \
    && if readelf -l target/x86_64-unknown-linux-musl/release/global-line-assessment-portal | grep -q "INTERP"; then \
         echo "ERROR: portal binary contains a dynamic ELF interpreter; scratch runtime is unsafe" >&2; exit 1; \
       fi \
    && file target/x86_64-unknown-linux-musl/release/global-line-assessment-portal

# Use scratch for the statically linked executable. This removes the Alpine
# runtime as a variable while investigating the previous container SIGSEGV.
# Only the CA trust bundle is copied from the build stage for outbound TLS.
FROM scratch AS runtime

ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="Global Line Assessment Portal" \
      org.opencontainers.image.description="Hardened Rust service for Global Line enterprise security assessment" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.source="https://github.com/engmsa1-ai/cybersecurity-portfolio" \
      org.opencontainers.image.vendor="Global Line LTD"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=10001:10001 \
    /workspace/target/x86_64-unknown-linux-musl/release/global-line-assessment-portal \
    /usr/local/bin/global-line-assessment-portal

ENV PORTAL_BIND_ADDRESS=0.0.0.0 \
    PORTAL_PORT=8080 \
    RUST_LOG=info \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

USER 10001:10001
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/global-line-assessment-portal"]
