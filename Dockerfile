# ============================================================
#  Dockerfile — Secure Multi-stage Build (Rust)
#  ============================================================
#  Stage 1: Build (full Rust toolchain with cache)
#  Stage 2: Run (minimal Alpine image, non-root user)
# ============================================================

# ---- Stage 1: Builder ----
FROM rust:1.85-slim-bookworm AS builder

# Install build dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy Cargo files first (for layer caching)
COPY Cargo.toml Cargo.lock ./

# Create target directory for cache
RUN mkdir -p target

# Download dependencies (cached if Cargo.toml unchanged)
RUN cargo fetch

# Copy source and build
COPY src/ ./src/
COPY tests/ ./tests/
COPY policies/ ./policies/
COPY samples/ ./samples/

# Build release binary
RUN cargo build --release --locked

# ---- Stage 2: Runner ----
FROM alpine:3.21 AS runner

# Security: no unnecessary packages
RUN apk add --no-cache \
    ca-certificates \
    bash \
    curl && \
    rm -rf /var/cache/apk/*

# Create non-root user
RUN addgroup -g 1001 -S appgroup && \
    adduser -u 1001 -S appuser -G appgroup

WORKDIR /app

# Copy binary from builder
COPY --from=builder --chown=appuser:appgroup /build/target/release/devsecops .

# Copy config files
COPY --from=builder --chown=appuser:appgroup /build/policies/ ./policies/
COPY --from=builder --chown=appuser:appgroup /build/samples/ ./samples/

# Security: set restrictive permissions
RUN chmod 755 /app/devsecops && \
    chmod -R 555 /app/policies /app/samples

USER appuser

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/devsecops", "health"] || exit 1

# Environment variables
ENV RUST_LOG=info
ENV APP_PORT=8080
ENV RUST_BACKTRACE=0

EXPOSE 8080

ENTRYPOINT ["/app/devsecops"]
CMD ["--help"]

# ---- Image Metadata ----
LABEL \
    org.opencontainers.image.title="DevSecOps Simulation Toolkit" \
    org.opencontainers.image.description="Complete 15-task DevSecOps security automation suite" \
    org.opencontainers.image.url="https://github.com/user/devsecops" \
    org.opencontainers.image.source="https://github.com/user/devsecops" \
    org.opencontainers.image.vendor="DevSecOps Team" \
    org.opencontainers.image.licenses="MIT" \
    org.opencontainers.image.version="2.0.0" \
    org.opencontainers.image.revision="${BUILD_REVISION}"
