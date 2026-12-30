# Rust Standard-Library-Only Server

A minimal HTTP server written entirely in Rust using only `std`.

## Guarantees
- No third-party Cargo dependencies.
- No JavaScript or TypeScript source.
- No Node.js, npm, Vite, frontend bundler, or WebAssembly.
- No runtime network calls or external services.
- HTTP server built with `std::net::TcpListener`.

## Requirements
- Rust stable toolchain (edition 2024).

## Run
```sh
cargo run --release
```

The server binds to `127.0.0.1:8080` by default. Set `BIND_ADDR` to override it.

## Test
```sh
cargo test --all-targets
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

## Routes
- `GET /` — server-rendered HTML page.
- `GET /health/live` — liveness response.
- Other paths — 404.
- Non-GET methods — 405.

## Security scope
The server sets baseline browser security headers and limits the request read buffer. This is a minimal starter, not a production-ready enterprise application. It does not implement authentication, authorization, TLS termination, persistence, rate limiting, or a reverse-proxy trust model. Deploy behind a correctly configured TLS reverse proxy and add those controls before production use.

## Dependency policy
The `Cargo.toml` intentionally contains no `[dependencies]` or `[dev-dependencies]` sections. Keep it that way unless a dependency is explicitly reviewed and approved.
