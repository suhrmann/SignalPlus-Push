# syntax=docker/dockerfile:1
FROM docker.io/library/rust:1-bookworm AS build
WORKDIR /src
# cmake and clang build aws-lc (TLS crypto); SQLite is compiled in (rusqlite "bundled").
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/signalplus-push /signalplus-push
RUN mkdir /data

# No shell, no package manager, runs as uid 65532. TLS roots are compiled into the binary.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /signalplus-push /usr/local/bin/signalplus-push
# A named volume mounted here inherits this ownership, so the non-root user can write the database.
COPY --from=build --chown=65532:65532 /data /data
ENV SIGNALPLUS_PUSH_CONFIG=/config/signalplus-push.toml
EXPOSE 8030 8031
HEALTHCHECK --interval=1m --timeout=5s CMD ["/usr/local/bin/signalplus-push", "health"]
ENTRYPOINT ["/usr/local/bin/signalplus-push"]
CMD ["serve"]
