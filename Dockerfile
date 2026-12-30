# syntax=docker/dockerfile:1
# Multi-stage image, built from the sources by .github/workflows/docker.yml on
# every v* tag and published to Docker Hub (attackscout/agent) and GHCR
# (ghcr.io/attackscout/attackscout-agent). Static binary, no CGO.
# Alpine keeps a shell for GitLab CI and Azure Pipelines container jobs.

# Same version as .go-version: the latest corrected Go. Both images on the same
# Alpine, a release that still gets security fixes (alpinelinux.org/releases).
ARG GO_VERSION=1.27.5

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine3.25 AS build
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

FROM alpine:3.25
# The cache directory belongs to the user, so that a volume mounted there can be
# written by "db update".
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates && adduser -D -u 10001 scanner \
    && install -d -o scanner -g scanner -m 750 /home/scanner/.cache
COPY --from=build /out/attackscout-agent /usr/local/bin/attackscout-agent
USER scanner
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/attackscout-agent"]
# --sysroot "": the packages of this image are not the ones of the scanned site
CMD ["scan", "--sysroot", "", "--root", "/src", "--project", "/src"]
