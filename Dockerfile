# syntax=docker/dockerfile:1
# Multi-stage image, built from the sources by .github/workflows/docker.yml on
# every v* tag and published to Docker Hub (attackscout/agent) and GHCR
# (ghcr.io/attackscout/attackscout-agent). Static binary, no CGO.
# Alpine keeps a shell for GitLab CI and Azure Pipelines container jobs.

ARG GO_VERSION=1.26.3

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath \
    -ldflags "-s -w -X github.com/attackscout/attackscout-agent/internal/cli.Version=${VERSION}" \
    -o /out/attackscout-agent .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 scanner
COPY --from=build /out/attackscout-agent /usr/local/bin/attackscout-agent
USER scanner
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/attackscout-agent"]
# --sysroot "": the packages of this image are not the ones of the scanned site
CMD ["scan", "--sysroot", "", "--root", "/src", "--project", "/src"]
