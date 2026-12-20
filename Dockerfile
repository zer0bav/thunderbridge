# Build: docker build -t thunderbridge .
# Usage: see docs/DOCKER.md

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked \
    && cp target/release/thunderbridge /thunderbridge \
    && mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /thunderbridge /usr/local/bin/thunderbridge
# Sessions, UID maps and the TLS certificate live under $XDG_CONFIG_HOME/thunderbridge.
COPY --from=build --chown=65532:65532 /data /data
ENV XDG_CONFIG_HOME=/data
VOLUME /data
# Only the TLS ports: `--bind` to a non-loopback address requires `--tls`.
EXPOSE 1993 1465
ENTRYPOINT ["/usr/local/bin/thunderbridge"]
CMD ["serve", "--bind", "0.0.0.0", "--tls"]
