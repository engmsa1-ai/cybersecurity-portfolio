# Backend migration notice

The former Node.js / TypeScript backend directory has been retired from this branch.

The supported backend implementation is the Rust/Axum workspace in [backend-rust](../backend-rust/README.md). Its container build is defined by [backend-rust/Dockerfile](../backend-rust/Dockerfile).

Do not restore npm manifests, TypeScript compiler configuration, Node runtime images, or JavaScript backend scripts here. Production readiness remains gated on the Rust API's authentication/session integration, authorization tests, database migration validation, and operational security review.
