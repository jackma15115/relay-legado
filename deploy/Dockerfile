# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath \
      -ldflags="-s -w -X github.com/jackma15115/relay-legado/internal/api.Version=${VERSION}" \
      -o /out/relay-legado ./cmd/relay

FROM alpine:3.20

LABEL org.opencontainers.image.title="relay-legado" \
      org.opencontainers.image.description="Generic self-hosted Go Legado book source relay with centralized sessions, SSRF guard, and zero-JS thin source export" \
      org.opencontainers.image.source="https://github.com/jackma15115/relay-legado" \
      org.opencontainers.image.url="https://github.com/jackma15115/relay-legado"

RUN apk add --no-cache ca-certificates tzdata su-exec \
 && adduser -D -H -u 10001 relay \
 && mkdir -p /data \
 && chown -R relay:relay /data

COPY --from=builder /out/relay-legado /usr/local/bin/relay-legado
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
 && chmod +x /usr/local/bin/docker-entrypoint.sh

WORKDIR /data

ENV LISTEN_ADDR=":8787" \
    RELAY_DATA_DIR="/data" \
    PUID="10001" \
    PGID="10001"

EXPOSE 8787
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
