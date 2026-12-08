# Multi-stage zero-dependency build for Noegesis (NOE)
# Produces a ~14 MB scratch image containing static noegesis-node + noegesis-wallet binaries + root CA certs.

FROM golang:1.27-alpine AS builder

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

# Zero external Go dependencies (CGO_ENABLED=0 fully static binaries)
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/noegesis-node ./cmd/noegesis-node && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/noegesis-wallet ./cmd/noegesis-wallet

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/noegesis-node /usr/local/bin/noegesis-node
COPY --from=builder /out/noegesis-wallet /usr/local/bin/noegesis-wallet

USER 65532:65532
WORKDIR /data
VOLUME ["/data"]

# 8090: HTTP Studio / Miner / OpenAI-compatible API | 9090: TCP P2P & PEX gossip
EXPOSE 8090 9090

ENTRYPOINT ["/usr/local/bin/noegesis-node"]
CMD ["-network", "testnet", "-addr", "0.0.0.0:8090", "-p2p-addr", "0.0.0.0:9090", "-data-dir", "/data"]
