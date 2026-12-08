# syntax=docker/dockerfile:1

# ---- build ---------------------------------------------------------------
FROM rust:1-bookworm AS build
WORKDIR /src

# Build dependencies first so they are cached across source changes.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src target/release/deps/whatsapp_mcp* target/release/whatsapp-mcp* \
          target/release/.fingerprint/whatsapp-mcp-*

COPY src ./src
COPY config.example.toml ./
# COPY keeps host mtimes, which can be older than the placeholder build: force a rebuild.
RUN touch src/main.rs \
 && cargo build --release --locked \
 && mkdir -p /out/data \
 && cp target/release/whatsapp-mcp /out/whatsapp-mcp \
 && /out/whatsapp-mcp --version

# ---- runtime -------------------------------------------------------------
# Distroless: glibc + CA certificates, no shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=build /out/whatsapp-mcp /usr/local/bin/whatsapp-mcp
COPY --from=build --chown=65532:65532 /out/data /data

ENV WAMCP_STORAGE__DATA_DIR=/data \
    WAMCP_SERVER__LISTEN=0.0.0.0:8080

# Never run as root.
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["/usr/local/bin/whatsapp-mcp", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/whatsapp-mcp"]
CMD ["serve"]
