# ==============================================================================
# Stage 1: Compile statically-verified Rust binary (`--locked` enforces Cargo.lock)
# ==============================================================================
FROM rust:1-bookworm AS builder

WORKDIR /build

# Cache dependencies in a separate Docker layer so rebuilds are fast
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release --locked && rm -rf src

# Copy actual source code and SQL migrations (embedded at compile time via `sqlx::migrate!`)
COPY src ./src
COPY migrations ./migrations
RUN touch src/main.rs && cargo build --release --locked && strip target/release/docstore

# ==============================================================================
# Stage 2: Minimal, hardened Debian runtime running as an unprivileged user
# ==============================================================================
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /app docstore \
    && mkdir -p /app/data/storage \
    && chown -R docstore:docstore /app

WORKDIR /app

# Copy ONLY the stripped release binary and static frontend assets (no compiler, no shell source!)
COPY --from=builder --chown=docstore:docstore /build/target/release/docstore /app/docstore
COPY --chown=docstore:docstore static /app/static

# SECURITY: Never run production containers as `root`!
USER docstore

EXPOSE 10000

CMD ["/app/docstore"]
