# syntax=docker/dockerfile:1
#
# Imagen de fe-api / fe-worker: compilación musl estática con cargo-chef y
# imagen final distroless sin shell, usuario no root (65532).
#
#   docker build --build-arg BIN=fe-api    -t fe-api .
#   docker build --build-arg BIN=fe-worker -t fe-worker .
#
# FEATURES (vacío por defecto; una feature del crate BIN) solo para la prueba de carga
# (deploy/carga/): FEATURES=carga habilita FE_FIRMA=carga (PKI de prueba) y,
# en fe-worker, FE_DIAN=simulador. Esa imagen nunca va a producción.
#
# Versiones fijadas: mantener RUST_IMAGE alineada con rust-toolchain.toml.
ARG RUST_IMAGE=rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# ---------- chef: toolchain + cargo-chef + cargo-auditable ----------
FROM ${RUST_IMAGE} AS chef
ARG CARGO_CHEF_VERSION=0.1.78
ARG CARGO_AUDITABLE_VERSION=0.7.8
RUN apk add --no-cache musl-dev \
 && cargo install --locked cargo-chef --version "${CARGO_CHEF_VERSION}" \
 && cargo install --locked cargo-auditable --version "${CARGO_AUDITABLE_VERSION}" \
 && rm -rf /usr/local/cargo/registry /usr/local/cargo/git
WORKDIR /app
# El toolchain fijado se instala aquí (con rustfmt/clippy de rust-toolchain.toml).
COPY rust-toolchain.toml ./
RUN cargo --version && rustup component list --installed

# ---------- planner: receta de dependencias ----------
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ---------- builder: dependencias cacheadas + binario ----------
FROM chef AS builder
ARG BIN=fe-api
ARG FEATURES=
# Trabajos de cargo en paralelo (vacío: todos los núcleos). Limita CPU y calor.
ARG JOBS=
# TARGETARCH lo define BuildKit según --platform (amd64, arm64). La imagen
# rust de esa arquitectura compila de forma nativa para su target musl.
ARG TARGETARCH
RUN case "${TARGETARCH:-amd64}" in \
      amd64) arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "arquitectura no soportada: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && echo "${arch}-unknown-linux-musl" > /app/.cargo-target \
 && rustup target add "$(cat /app/.cargo-target)"
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --locked ${JOBS:+--jobs "${JOBS}"} --target "$(cat /app/.cargo-target)" \
      ${FEATURES:+--features "${BIN}/${FEATURES}"} --recipe-path recipe.json
COPY . .
# `auditable` guarda en el binario la lista de crates compilados: de ahí la
# leen el SBOM (scripts/sbom.sh) y Trivy.
RUN t="$(cat /app/.cargo-target)" \
 && cargo auditable build --release --locked ${JOBS:+--jobs "${JOBS}"} --target "${t}" --bin "${BIN}" \
      ${FEATURES:+--features "${BIN}/${FEATURES}"} \
 && cp "target/${t}/release/${BIN}" /app/servicio

# ---------- runtime: distroless estático, no root ----------
FROM ${RUNTIME_IMAGE} AS runtime
ARG BIN=fe-api
LABEL org.opencontainers.image.title="${BIN}" \
      org.opencontainers.image.description="Facturación electrónica DIAN - ${BIN}"
COPY --from=builder --chown=0:0 --chmod=0555 /app/servicio /usr/local/bin/servicio
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/servicio"]
