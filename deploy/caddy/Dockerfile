FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

# The file capability would make exec fail once every capability is dropped.
# Docker lets unprivileged users bind low ports, so it is not needed.
RUN setcap -r /usr/bin/caddy \
    && chown -R 65532:65532 /data /config
COPY Caddyfile /etc/caddy/Caddyfile

USER 65532:65532
