# syntax=docker/dockerfile:1.7
# Builds any Go service of the workspace. Context: repository root.
#   docker build -f build/docker/go-service.Dockerfile --build-arg SERVICE=controlplane .
# GO_TAGS=devlicense builds a development image that trusts the publicly
# known development license root (ADR-0081); release images never set it.
# Base images are pinned by digest in the FROM lines themselves, where
# Dependabot updates them and scanners read them (no ARG indirection).

FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS build
ARG SERVICE
ARG VERSION=0.0.0-dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
ARG GO_TAGS=
RUN test -n "${SERVICE}" || (echo "SERVICE build arg is required" >&2; exit 1)
RUN case "${GO_TAGS}" in ""|devlicense) ;; *) echo "GO_TAGS is empty or devlicense" >&2; exit 1;; esac
WORKDIR /src
# Module files first for layer caching.
COPY go.work go.work.sum ./
COPY libs/go/license/go.mod libs/go/license/
COPY libs/go/platform/go.mod libs/go/platform/go.sum libs/go/platform/
COPY services/controlplane/go.mod services/controlplane/go.sum services/controlplane/
COPY services/ssh-gateway/go.mod services/ssh-gateway/go.sum services/ssh-gateway/
COPY services/db-gateway/go.mod services/db-gateway/go.sum services/db-gateway/
COPY services/web-browser/go.mod services/web-browser/go.sum services/web-browser/
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY libs/ libs/
COPY services/ services/
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    go build -tags "${GO_TAGS}" \
      -ldflags "-s -w -buildid= \
        -X github.com/su2626/bastionos/libs/go/platform/version.Version=${VERSION} \
        -X github.com/su2626/bastionos/libs/go/platform/version.Commit=${COMMIT} \
        -X github.com/su2626/bastionos/libs/go/platform/version.BuildDate=${BUILD_DATE}" \
      -o /out/service ./services/${SERVICE}/cmd/${SERVICE}
# Empty directories for the little a service keeps (recordings/, the SSH
# gateway's recordings, ADR-0052; drives/, the exchange drives of native
# RDP clients, ADR-0135): a volume mounted there takes their owner.
RUN mkdir -p /out/state/recordings /out/state/drives /out/state/ha

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG SERVICE
ARG VERSION=0.0.0-dev
ARG GO_TAGS=
LABEL com.bastion-os.go-tags="${GO_TAGS}" \
      org.opencontainers.image.title="bastionos-${SERVICE}" \
      org.opencontainers.image.vendor="BastionOS" \
      org.opencontainers.image.url="https://bastion-os.com" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/service /usr/local/bin/service
COPY --from=build --chown=65532:65532 --chmod=0700 /out/state /var/lib/bastionos
# distroless "nonroot" user (UID/GID 65532)
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=4s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/service", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/service"]
CMD ["serve"]
