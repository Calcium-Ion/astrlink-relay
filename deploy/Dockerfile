# Pin the multi-platform index, updating the patch tag and digest together.
FROM golang:1.26.10-bookworm@sha256:5de7c99eb78ca5e515a4c340235d0955ec5964a5071c492c15503d7c267da473 AS build
# Unset inherits the Go toolchain default. Override with --build-arg GOPROXY=...
ARG GOPROXY
ENV CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
RUN install -d -m 0700 -o 65532 -g 65532 /out/data && \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" \
      -o /out/astrlink-relay ./cmd/astrlink-relay

FROM scratch
COPY --from=build /out/ /
USER 65532:65532
ENTRYPOINT ["/astrlink-relay"]
