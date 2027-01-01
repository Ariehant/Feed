# PgBouncer as published, with newer libraries than its own image, and without a shell
# or anything else that it does not use. What is copied must
# be all that it needs from there: compare `ldd` when changing a version.
FROM edoburu/pgbouncer:v1.26.2-p0@sha256:001ba8507c02529935f25116d7ca678b95a1112c7b1d8b682f6d986b8c76f28c AS upstream

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY --from=upstream /usr/bin/pgbouncer /usr/bin/pg_isready /usr/bin/
COPY --from=upstream /usr/lib/libevent-2.1.so.7 /usr/lib/libpq.so.5 /usr/lib/
RUN ["/sbin/apk", "add", "--no-network", "libssl3", "zlib"]
RUN ["/sbin/apk", "del", "--no-network", "alpine-baselayout", "alpine-release", "apk-tools", "busybox", "libc-utils"]

USER 65532:65532
ENTRYPOINT ["/usr/bin/pgbouncer", "/etc/pgbouncer/pgbouncer.ini"]
