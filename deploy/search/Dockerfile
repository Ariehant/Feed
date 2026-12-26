FROM getmeili/meilisearch:v1.60.2@sha256:b157ba34b1b66bd0a9bfe88a67b50bcd75048a33eea23d5b3a421b42de9fcc64

RUN mkdir -p /meili_data && chown -R 65532:65532 /meili_data
COPY start.sh /start.sh

USER 65532:65532
ENTRYPOINT ["/bin/sh", "/start.sh"]
