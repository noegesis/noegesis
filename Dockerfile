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
# Wire v11 requires explicit genesis, hash and data paths. No implicit network.
# See scripts/ci/docker_e2e.sh for isolated three-node devnets. The HTTP
# listener is container-local. No service ports are published to the host.
#
# In-Container Wallet Usage (scratch has no HOME -> default path resolves to /data/wallet.json):
#   docker run --rm -v noegesis-data:/data \
#     --entrypoint /usr/local/bin/noegesis-wallet \
#     noegesis:local keygen -out /data/wallet.json
#   WARNING: /data/wallet.json and /data/node-identity.json live inside VOLUME ["/data"].
#   Back them up BEFORE running `docker volume rm` or `docker compose down -v`!

# Pinned multi-arch OCI index digest for golang:1.27.2-alpine (Go 1.27.2, matching go.mod toolchain)
FROM golang:1.27.2-alpine@sha256:f92b6ef800e499660581efdabdf25d9d817a9d124eaf900924f0504e7e27e12d AS builder

ENV GOTOOLCHAIN=local

ARG VERSION=0.9.1-dev
ARG COMMIT=unknown

WORKDIR /src

# Install CA certificates for optional read-only HTTPS `check-update` verification
RUN apk add --no-cache ca-certificates && mkdir -p /data && chown 65532:65532 /data

COPY go.mod ./
# Fail build immediately if the builder image Go patch version drifts from go.mod's pinned toolchain.
RUN EXPECTED_GO="$(awk '$1=="toolchain"{print $2; found=1} END{if(!found) exit 1}' go.mod || awk '$1=="go"{print "go"$2}' go.mod)" && \
    ACTUAL_GO="$(go env GOVERSION)" && \
    echo "Docker builder Go version: ${ACTUAL_GO} (go.mod pinned: ${EXPECTED_GO})" && \
    test "${ACTUAL_GO}" = "${EXPECTED_GO}"
COPY crypto/ ./crypto/
COPY evalvm/ ./evalvm/
COPY protocol/ ./protocol/
COPY storage/ ./storage/
COPY internal/ ./internal/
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
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"

COPY LICENSE /usr/share/doc/noegesis/LICENSE
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/noegesis-node /usr/local/bin/noegesis-node
COPY --from=builder /out/noegesis-wallet /usr/local/bin/noegesis-wallet

USER 65532:65532
WORKDIR /data
VOLUME ["/data"]

# Only P2P is available outside container loopback.
EXPOSE 9090

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/noegesis-node", "healthcheck", "-url", "http://127.0.0.1:8090/api/status"]

ENTRYPOINT ["/usr/local/bin/noegesis-node"]
CMD ["help"]
