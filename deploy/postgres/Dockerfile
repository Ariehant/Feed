# Postgres 16 with pgmq. pgmq is a pure SQL extension, so its release files are
# vendored in ./pgmq (upstream tag v1.13.2) rather than fetched at build time.
FROM postgres:16.16-trixie@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084

COPY pgmq/ /tmp/pgmq/
RUN cd /tmp/pgmq \
    && sha256sum --check --strict SHA256SUMS \
    && install -m 0644 pgmq.control pgmq--1.13.2.sql /usr/share/postgresql/16/extension/ \
    && rm -r /tmp/pgmq
COPY --chmod=0444 initdb/ /docker-entrypoint-initdb.d/

USER postgres
