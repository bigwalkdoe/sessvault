FROM docker.io/library/rust:1-alpine AS builder
WORKDIR /app
COPY . .
RUN cargo build --locked --release

FROM docker.io/library/alpine:3.21
RUN apk add --no-cache dbus
COPY --from=builder /app/target/release/sessvault /usr/local/bin/sessvault
RUN adduser -D -H -u 10001 mcp && mkdir -p /data /workspace && chown mcp:mcp /data /workspace
USER mcp
WORKDIR /workspace
ENV XDG_DATA_HOME=/data HOME=/data
# The keyring is optional: set SESSVAULT_MASTER_KEY_HEX (64 hex chars) to run
# headless without a secret-service/dbus session.
CMD ["sessvault", "serve"]