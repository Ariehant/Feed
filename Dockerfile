# syntax=docker/dockerfile:1
# Not the slim variant: libsodium's build needs make.
FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
WORKDIR /src
# The image already ships the toolchain named in rust-toolchain.toml; this stops
# rustup from downloading the lint components listed there.
ENV RUSTUP_TOOLCHAIN=1.100.1
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release --bin feed-web --bin feed-worker --bin feed-migrate --bin feed-admin \
    && install -D -t /out target/release/feed-web target/release/feed-worker target/release/feed-migrate target/release/feed-admin

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime
USER 65532:65532

FROM runtime AS migrate
COPY --from=build /out/feed-migrate /feed-migrate
ENTRYPOINT ["/feed-migrate"]

FROM runtime AS admin
COPY --from=build /out/feed-admin /feed-admin
ENTRYPOINT ["/feed-admin"]

FROM runtime AS worker
# glibc would otherwise keep what a large document needed, once per thread.
ENV MALLOC_ARENA_MAX=2 MALLOC_TRIM_THRESHOLD_=1048576 MALLOC_MMAP_THRESHOLD_=262144
COPY --from=build /out/feed-worker /feed-worker
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s CMD ["/feed-worker", "healthcheck"]
ENTRYPOINT ["/feed-worker"]

FROM runtime AS web
COPY --from=build /out/feed-web /feed-web
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s CMD ["/feed-web", "healthcheck"]
ENTRYPOINT ["/feed-web"]
