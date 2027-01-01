# Meilisearch as published, on a base with fewer known flaws than its own. It was
# built for Alpine, so it brings its C library along.
FROM getmeili/meilisearch:v1.60.2@sha256:b157ba34b1b66bd0a9bfe88a67b50bcd75048a33eea23d5b3a421b42de9fcc64 AS upstream

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
COPY --from=upstream /bin/meilisearch /bin/
COPY --from=upstream /lib/ld-musl-*.so.1 /usr/lib/libgcc_s.so.1 /lib/
RUN mkdir -p /meili_data && chown -R 65532:65532 /meili_data
COPY start.sh /start.sh
ENV MEILI_HTTP_ADDR=0.0.0.0:7700

USER 65532:65532
WORKDIR /meili_data
ENTRYPOINT ["/bin/sh", "/start.sh"]
