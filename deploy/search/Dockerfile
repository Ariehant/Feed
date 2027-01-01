# Meilisearch as published, on a base that is newer than its own.
FROM getmeili/meilisearch:v1.60.2@sha256:b157ba34b1b66bd0a9bfe88a67b50bcd75048a33eea23d5b3a421b42de9fcc64 AS upstream

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY --from=upstream /bin/meilisearch /bin/
COPY --from=upstream /usr/lib/libgcc_s.so.1 /usr/lib/
RUN mkdir -p /meili_data && chown -R 65532:65532 /meili_data
COPY start.sh /start.sh
ENV MEILI_HTTP_ADDR=0.0.0.0:7700

USER 65532:65532
WORKDIR /meili_data
ENTRYPOINT ["/bin/sh", "/start.sh"]
