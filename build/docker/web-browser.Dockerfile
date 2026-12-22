# syntax=docker/dockerfile:1.7
# The browser service of web sessions (ADR-0125): Chromium and TigerVNC's
# Xvnc on Debian, run by the web-browser service. Context: repository root.
#   docker build -f build/docker/web-browser.Dockerfile -t bastionos/web-browser:dev .
# Chromium and Xvnc are separate programs the service starts, not linked
# into it (TigerVNC is GPL-2.0, run as a program as guacd's libraries are).

FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS build
ARG VERSION=0.0.0-dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
WORKDIR /src
COPY go.work go.work.sum ./
COPY libs/go/license/go.mod libs/go/license/
COPY libs/go/platform/go.mod libs/go/platform/go.sum libs/go/platform/
COPY services/controlplane/go.mod services/controlplane/go.sum services/controlplane/
COPY services/ssh-gateway/go.mod services/ssh-gateway/go.sum services/ssh-gateway/
COPY services/db-gateway/go.mod services/db-gateway/go.sum services/db-gateway/
COPY services/web-browser/go.mod services/web-browser/go.sum services/web-browser/
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY libs/ libs/
COPY services/web-browser/ services/web-browser/
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    go build \
      -ldflags "-s -w -buildid= \
        -X github.com/su2626/bastionos/libs/go/platform/version.Version=${VERSION} \
        -X github.com/su2626/bastionos/libs/go/platform/version.Commit=${COMMIT} \
        -X github.com/su2626/bastionos/libs/go/platform/version.BuildDate=${BUILD_DATE}" \
      -o /out/service ./services/web-browser/cmd/web-browser

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="bastionos-web-browser" \
      org.opencontainers.image.vendor="BastionOS" \
      org.opencontainers.image.url="https://bastion-os.com" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
# Chromium from Debian's security updates, Xvnc, and fonts for the pages of
# Western and Asian interfaces. No shell tools beyond the base image's.
# The day of the build: a new day runs the package step again instead of
# reusing the layer cache of the runner, so a security update of the
# distribution reaches the image (scripts/ci/build-images.sh).
ARG PACKAGES_DATE=unset
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      chromium tigervnc-standalone-server ca-certificates \
      fonts-dejavu-core fonts-liberation2 fonts-noto-cjk \
 && apt-get purge -y --auto-remove \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/*
# Managed policies: no developer tools, downloads, printing, password
# manager, file dialogs or certificate-error bypass (ADR-0125).
COPY services/web-browser/policies/bastionos.json /etc/chromium/policies/managed/bastionos.json
COPY --from=build /out/service /usr/local/bin/service
RUN groupadd -g 65532 browser && useradd -u 65532 -g 65532 -M -d /nonexistent -s /usr/sbin/nologin browser
# The sessions' files and X's sockets live in a tmpfs at /tmp.
USER 65532:65532
EXPOSE 4823
HEALTHCHECK --interval=10s --timeout=4s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/service", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/service"]
CMD ["serve"]
