# Local stand-in for S3-compatible object storage. Production uses a real one.
FROM versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158

RUN mkdir -p /data/feed /data/backup && chown -R 65532:65532 /data
COPY start.sh /start.sh

USER 65532:65532
ENTRYPOINT ["/bin/sh", "/start.sh"]
