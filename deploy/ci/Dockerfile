# syntax=docker/dockerfile:1
# Imagen de herramientas para CI local (scripts/ci-local.sh). Solo desarrollo.
# Contiene el toolchain fijado en rust-toolchain.toml + rustfmt, clippy,
# cargo-audit y cargo-deny. No se publica ni se usa en producción.
ARG RUST_IMAGE=rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0
FROM ${RUST_IMAGE}

ARG CARGO_AUDIT_VERSION=0.23.0
ARG CARGO_DENY_VERSION=0.22.3

RUN apk add --no-cache musl-dev pkgconfig git \
 && rustup component add rustfmt clippy \
 && cargo install --locked cargo-audit --version "${CARGO_AUDIT_VERSION}" \
 && cargo install --locked cargo-deny --version "${CARGO_DENY_VERSION}" \
 && rm -rf /usr/local/cargo/registry /usr/local/cargo/git \
 && chmod -R a+rX /usr/local/rustup /usr/local/cargo

# CARGO_HOME de trabajo (registro) va en un volumen con nombre montado por el
# script; los binarios de herramientas quedan en /usr/local/cargo/bin.
ENV PATH=/usr/local/cargo/bin:$PATH
