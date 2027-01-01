# PgBouncer without OpenSSL: the networks it is on do not leave the host, so nothing
# here speaks TLS to it. Published images have OpenSSL, and its flaws.
FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
WORKDIR /src
ADD --checksum=sha256:bc3c7241160cda1648d34a89bea317b2a0be5db0a276b4232b4a880d603956d7 https://github.com/pgbouncer/pgbouncer/releases/download/pgbouncer_1_26_2/pgbouncer-1.26.2.tar.gz ./
# libevent is linked in, so its fixes come with a newer base image.
RUN tar --extract --gzip --strip-components=1 --file pgbouncer-1.26.2.tar.gz \
    && ./configure --without-openssl --without-cares \
        LIBEVENT_CFLAGS=" " LIBEVENT_LIBS="-l:libevent_extra.a -l:libevent_core.a" \
    && make pgbouncer \
    && strip pgbouncer
COPY health.rs ./
RUN rustc --edition 2024 -C target-feature=+crt-static -C strip=symbols -D warnings health.rs

FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
COPY --from=build /src/pgbouncer /src/health /usr/bin/

USER 65532:65532
ENTRYPOINT ["/usr/bin/pgbouncer", "/etc/pgbouncer/pgbouncer.ini"]
