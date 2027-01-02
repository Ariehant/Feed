# Not the slim variant: libsodium's build needs make.
FROM rust:1.101.0-trixie@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be AS build
WORKDIR /src
# The image already ships the toolchain named in rust-toolchain.toml; this stops
# rustup from downloading the lint components listed there.
ENV RUSTUP_TOOLCHAIN=1.101.0
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release --bin feed-web --bin feed-worker --bin feed-migrate --bin feed-admin --bin feed-backup \
    && install -D -t /out target/release/feed-web target/release/feed-worker target/release/feed-migrate target/release/feed-admin target/release/feed-backup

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

# Postgres 16 with pgmq. pgmq is a pure SQL extension, so its release files are
# vendored in deploy/postgres/pgmq (upstream tag v1.13.2) rather than fetched at build time.
FROM postgres:16.16-trixie@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084 AS postgres
COPY deploy/postgres/pgmq/ /tmp/pgmq/
RUN cd /tmp/pgmq \
    && sha256sum --check --strict SHA256SUMS \
    && install -m 0644 pgmq.control pgmq--1.13.2.sql /usr/share/postgresql/16/extension/ \
    && rm -r /tmp/pgmq
COPY --chmod=0444 deploy/postgres/initdb/ /docker-entrypoint-initdb.d/
USER postgres

# With the same Postgres, to dump it, and to try out the dumps in a server of its own.
FROM postgres AS backup
USER root
RUN install -d -o postgres -g postgres -m 0700 /scratch
USER postgres
COPY --from=runtime /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/feed-backup /feed-backup
HEALTHCHECK --interval=10s --timeout=5s --start-period=1h CMD ["/feed-backup", "healthcheck"]
ENTRYPOINT ["/feed-backup"]
