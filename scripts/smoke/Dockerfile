# What plays the outside world in the smoke test. It has a shell and tools for looking
# around, which the real images do not.
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

# The file capability would make exec fail once every capability is dropped.
RUN setcap -r /usr/bin/caddy

USER 65532:65532
