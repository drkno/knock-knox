FROM rust:1.100-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS builder
WORKDIR /build
RUN apk add --no-cache musl-dev build-base
COPY Cargo.toml Cargo.lock ./
# Cargo wants a source file before it will fetch. The real one replaces this below.
RUN mkdir src && touch src/main.rs && cargo fetch --locked
COPY src src
COPY templates templates
COPY static static
COPY rules rules
COPY tests tests
RUN cargo test --release --locked && cargo build --release --locked && cp target/release/knock-knox /knock-knox
# The final image has no libraries. Rust links musl statically by default, so stop if that changes.
RUN readelf -h /knock-knox > /dev/null && ! readelf -lW /knock-knox | grep INTERP && ! readelf -dW /knock-knox | grep NEEDED

# The current month's databases, fetched at build time because they are too big for git.
FROM builder AS geoip
COPY scripts/update-geoip.sh /
RUN /update-geoip.sh /geoip

# Nothing but the program and its data: no shell, no package manager, no libraries.
FROM scratch
COPY --from=builder /knock-knox /knock-knox
COPY --from=geoip /geoip /usr/share/geoip
USER 65534:65534
ENTRYPOINT ["/knock-knox"]
