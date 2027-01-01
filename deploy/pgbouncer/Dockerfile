# PgBouncer as published, on a base that is newer than its own. What is copied must
# be all that it needs from there: compare `ldd` when changing a version.
FROM edoburu/pgbouncer:v1.26.2-p0@sha256:001ba8507c02529935f25116d7ca678b95a1112c7b1d8b682f6d986b8c76f28c AS upstream

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY --from=upstream /usr/bin/pgbouncer /usr/bin/pg_isready /usr/bin/
COPY --from=upstream /usr/lib/libevent-2.1.so.7 /usr/lib/libpq.so.5 /usr/lib/

USER 65532:65532
ENTRYPOINT ["/usr/bin/pgbouncer", "/etc/pgbouncer/pgbouncer.ini"]
