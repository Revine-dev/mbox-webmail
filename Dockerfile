# Stage 1: Build release binary (supports linux/amd64 and linux/arm64)
FROM rust:1-bookworm AS builder

WORKDIR /app

# Cache dependencies first
COPY Cargo.toml ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release \
    && rm -rf src

# Build actual application
COPY src ./src
RUN touch src/main.rs && cargo build --release

# Stage 2: Minimal runtime image (~35 MB, read-only & non-root friendly)
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 app \
    && useradd -u 1000 -g 1000 -m -s /usr/sbin/nologin app \
    && mkdir -p /data/mbox /data/db \
    && chown -R 1000:1000 /data

COPY --from=builder /app/target/release/mbox-webmail /usr/local/bin/mbox-webmail

USER 1000:1000

ENV HOST=0.0.0.0 \
    PORT=8080 \
    MBOX_PATH=/data/mbox \
    DB_PATH=/data/db/mail.db

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/mbox-webmail", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/mbox-webmail"]
