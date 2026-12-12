# Pin the builder to the native build platform. Without this, buildx runs the
# whole stage under QEMU emulation for every non-native target platform. Go
# cross-compiles on its own via GOARCH below, so emulation buys nothing.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETARCH

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w \
      -X github.com/DunkelCloud/ToolMesh/internal/version.Version=${VERSION} \
      -X github.com/DunkelCloud/ToolMesh/internal/version.Commit=${COMMIT} \
      -X github.com/DunkelCloud/ToolMesh/internal/version.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -o /toolmesh ./cmd/toolmesh

FROM scratch

# Ownership proof for the official MCP registry: it accepts this image as a
# package of the server named in server.json only when the image carries that
# name in this label. Keep the value equal to "name" in server.json.
LABEL io.modelcontextprotocol.server.name="io.github.DunkelCloud/toolmesh"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /toolmesh /toolmesh

EXPOSE 8080

ENTRYPOINT ["/toolmesh"]
