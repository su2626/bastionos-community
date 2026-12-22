# syntax=docker/dockerfile:1.7
# Keepalived for the virtual IP of highly available installations
# (ADR-0145, compose.ha-hosts.yaml). Context: repository root.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="bastionos-keepalived" \
      org.opencontainers.image.vendor="BastionOS" \
      org.opencontainers.image.url="https://bastion-os.com" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
# The day of the build: a new day runs the package step again instead of
# reusing the layer cache of the runner, so a security update of the
# distribution reaches the image (scripts/ci/build-images.sh).
ARG PACKAGES_DATE=unset
RUN apt-get update \
 && apt-get install -y --no-install-recommends keepalived curl ca-certificates \
 && apt-get purge -y --auto-remove \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* \
 && mkdir -p /run/keepalived /etc/bastionos-ha
COPY --chmod=0755 build/docker/keepalived/entrypoint.sh /usr/local/bin/bastionos-keepalived
COPY --chmod=0755 build/docker/keepalived/ready.sh /usr/local/bin/bastionos-ready
# VRRP needs root with NET_ADMIN and NET_RAW on the host's network
# (network_mode: host); the container gets those capabilities only, and
# reads its configuration from a read-only volume.
# trivy:ignore:DS002
USER root
ENTRYPOINT ["/usr/local/bin/bastionos-keepalived"]
