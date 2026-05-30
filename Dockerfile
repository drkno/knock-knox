# ════════════════════════════════════════════════════════════════════════════
# Stage 1 — JS bundle
#   Builds static/bundle.js from static/app.js using esbuild.
#   Only re-runs when JS source changes.
# ════════════════════════════════════════════════════════════════════════════
FROM node:22-alpine AS js-builder

WORKDIR /build

# Install dependencies (cached layer)
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

# Copy JS source and build
COPY static/app.js  static/app.js
COPY static/setup.js static/setup.js
RUN node_modules/.bin/esbuild static/app.js \
        --bundle \
        --outfile=static/bundle.js \
        --platform=browser \
        --format=iife \
        --global-name=_kkBundle \
        --minify

# ════════════════════════════════════════════════════════════════════════════
# Stage 2 — Rust binary (statically linked via musl)
#   Produces a fully static binary with no libc dependency.
#   The scratch final image requires this.
# ════════════════════════════════════════════════════════════════════════════
FROM rust:1.87-alpine AS rust-builder

# musl-dev   — C headers for musl libc (needed by ring, openssl, sqlx, etc.)
# pkgconfig  — lets build scripts locate system libraries
# openssl-dev — reqwest TLS
# perl       — openssl's build script
RUN apk add --no-cache musl-dev pkgconfig openssl-dev openssl-libs-static perl

# Add the musl target
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /build

# Cache dependencies: copy manifests first, build a dummy binary, then
# replace with real source. This avoids re-downloading crates on every
# source-only change.
# include_str! in main.rs references static/* and data files at compile time,
# so we need empty placeholder files present during the dep-cache build.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src static && \
    echo 'fn main(){}' > src/main.rs && \
    touch static/index.html static/style.css static/bundle.js \
          http_exploits.json honeypot_response.html ignored_ips.txt && \
    SQLX_OFFLINE=true \
    OPENSSL_STATIC=1 \
    cargo build --release --target x86_64-unknown-linux-musl && \
    rm -rf src target/x86_64-unknown-linux-musl/release/knockknock2*

# Real source
COPY src/ src/

# Static assets are embedded via include_str! at compile time — copy them
# so the build can see them. The bundle.js produced in stage 1 replaces
# the checked-in placeholder (if any).
COPY static/index.html   static/index.html
COPY static/style.css    static/style.css
COPY --from=js-builder /build/static/bundle.js static/bundle.js

# Runtime data files referenced by include_str! or loaded at startup
COPY http_exploits.json      ./
COPY honeypot_response.html  ./
COPY ignored_ips.txt         ./

# Build the real binary — fully static
RUN SQLX_OFFLINE=true \
    OPENSSL_STATIC=1 \
    cargo build --release --target x86_64-unknown-linux-musl

# Strip debug symbols to shrink the binary
RUN strip target/x86_64-unknown-linux-musl/release/knockknock2

# ════════════════════════════════════════════════════════════════════════════
# Stage 3 — Final scratch image
#   Contains ONLY:
#     • the static binary
#     • GeoIP databases (loaded at runtime, not embeddable as they're large)
#     • the SQLite database file (empty seed — persisted via volume mount)
#     • SSL CA certificates (needed by reqwest for HTTPS outbound)
# ════════════════════════════════════════════════════════════════════════════

# Pull ca-certificates from a minimal image so we can copy them to scratch
FROM alpine:3.21 AS certs
RUN apk add --no-cache ca-certificates

FROM scratch

# CA bundle for TLS (reqwest / outbound HTTPS calls)
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# The binary
COPY --from=rust-builder \
    /build/target/x86_64-unknown-linux-musl/release/knockknock2 \
    /knockknock2

# GeoIP databases — must be provided at runtime; mount a volume or COPY
# your licensed copies here. Placeholders are copied if they exist in the
# build context; replace with real MaxMind / DB-IP files for production.
COPY dbip-country.mmdb /dbip-country.mmdb
COPY dbip-asn.mmdb     /dbip-asn.mmdb

# Runtime data (exploit signatures, proxy response template, ignore list)
COPY --from=rust-builder /build/http_exploits.json     /http_exploits.json
COPY --from=rust-builder /build/honeypot_response.html /honeypot_response.html
COPY --from=rust-builder /build/ignored_ips.txt        /ignored_ips.txt

# SQLite DB is created on first run — persist it via a named volume.
# VOLUME ["/data"]
# The app currently expects honeypot.db in the working directory.
WORKDIR /

EXPOSE 8080 8081

ENV PORT_HONEYPOT=8080
ENV PORT_DASHBOARD=8081

# SSL cert location for reqwest
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

ENTRYPOINT ["/knockknock2"]
