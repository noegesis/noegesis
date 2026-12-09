# Multi-stage zero-dependency build for Noegesis (NOE)
# Produces a ~16 MB scratch image containing static noegesis-node (~8.6 MB) +
# noegesis-wallet (~7.1 MB) binaries + root CA certs.
#
# Build with traceable version & commit metadata:
#   docker build \
#     --build-arg VERSION=0.9.1-dev \
#     --build-arg COMMIT=$(git rev-parse --short=12 HEAD) \
#     -t noegesis:local .
#
# SECURITY DEFAULT — LOOPBACK BIND ONLY:
#   Default CMD binds HTTP and P2P strictly to 127.0.0.1 so standalone containers
#   never expose local APIs to LAN/WAN by accident. Override `-addr` / `-p2p-addr`
#   explicitly only when intentionally publishing behind a firewall or loopback port-forward:
#     docker run -d --name noegesis-devnet \
#       -p 127.0.0.1:8090:8090 \
#       -v noegesis-data:/data \
#       noegesis:local -network devnet -addr 0.0.0.0:8090 -p2p-addr 127.0.0.1:9090 -data-dir /data
#
# Default Network Note:
#   Default CMD runs `-network devnet` so a standalone container immediately works
#   as a local interactive Studio sandbox (until public testnet DNS seeds launch).
#   For a local 3-node zero-premine BFT testnet cluster, use `docker compose up`
#   or `docker compose -f docker-compose.bft.yml up`, or override CMD with
#   `-network testnet -genesis-file /data/genesis.json -peers <host:port> ...`.
#
# In-Container Wallet Usage (scratch has no HOME -> default path resolves to /data/wallet.json):
#   docker run --rm -v noegesis-data:/data \
#     --entrypoint /usr/local/bin/noegesis-wallet \
#     noegesis:local keygen -out /data/wallet.json
#   WARNING: /data/wallet.json and /data/node-identity.json live inside VOLUME ["/data"].
#   Back them up BEFORE running `docker volume rm` or `docker compose down -v`!

# Pinned multi-arch OCI index digest for golang:1.27-alpine (reproducible builder)
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

ARG VERSION=0.9.1-dev
ARG COMMIT=unknown

WORKDIR /src

# Install CA certificates for optional read-only HTTPS `check-update` verification
RUN apk add --no-cache ca-certificates && mkdir -p /data && chown 65532:65532 /data

COPY go.mod ./
COPY crypto/ ./crypto/
COPY evalvm/ ./evalvm/
COPY protocol/ ./protocol/
COPY storage/ ./storage/
COPY ledger/ ./ledger/
COPY miner/ ./miner/
COPY p2p/ ./p2p/
COPY node/ ./node/
COPY cmd/ ./cmd/

# Zero external Go dependencies (CGO_ENABLED=0 fully static binaries) with injected VERSION + COMMIT
RUN LDFLAGS="-s -w -X github.com/noegesis/noegesis/p2p.BuildVersion=${VERSION} -X github.com/noegesis/noegesis/p2p.BuildCommit=${COMMIT}" && \
    CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/noegesis-node ./cmd/noegesis-node && \
    CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/noegesis-wallet ./cmd/noegesis-wallet

FROM scratch

ARG VERSION=0.9.1-dev
ARG COMMIT=unknown

LABEL org.opencontainers.image.title="Noegesis Node & Wallet" \
      org.opencontainers.image.description="Zero-dependency post-quantum Proof-of-Intelligence node and CLI wallet" \
      org.opencontainers.image.source="https://github.com/noegesis/noegesis" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/noegesis-node /usr/local/bin/noegesis-node
COPY --from=builder /out/noegesis-wallet /usr/local/bin/noegesis-wallet

USER 65532:65532
WORKDIR /data
VOLUME ["/data"]

# 8090: HTTP Studio / Signed-TX / OpenAI-compatible API (bind 127.0.0.1:8090:8090 on host!)
# 9090: TCP P2P & PEX gossip
EXPOSE 8090 9090

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/noegesis-node", "healthcheck", "-url", "http://127.0.0.1:8090/api/status"]

ENTRYPOINT ["/usr/local/bin/noegesis-node"]
CMD ["-network", "devnet", "-addr", "127.0.0.1:8090", "-p2p-addr", "127.0.0.1:9090", "-data-dir", "/data"]
