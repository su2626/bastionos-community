# syntax=docker/dockerfile:1.7
# Web UI: static assets served by unprivileged NGINX. Context: repository root.
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS build
WORKDIR /src
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.30-alpine-slim@sha256:5d8bb9437d74a600ec5dbf90c035451c724dc33eac8d3a71078f6f8612c345f6
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="bastionos-web" \
      org.opencontainers.image.vendor="BastionOS" \
      org.opencontainers.image.url="https://bastion-os.com" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
# Security fixes released before the upstream image is rebuilt. The base
# image pins nginx to the exact version it was built with (/etc/apk/world),
# so a plain upgrade would keep it: nginx is taken again, unpinned, from
# its own signed repository (the key ships in the image), never from
# Alpine's differently packaged nginx. Trivy fails the build on any fixable
# critical finding left. This runs before the console is copied: the
# package ships its own /usr/share/nginx/html/index.html.
USER root
# The day of the build: a new day runs the package step again instead of
# reusing the layer cache of the runner, so a security update of the
# distribution reaches the image (scripts/ci/build-images.sh).
ARG PACKAGES_DATE=unset
RUN echo "@nginx https://nginx.org/packages/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" >> /etc/apk/repositories \
 && apk add --no-cache --upgrade nginx@nginx \
 && apk upgrade --no-cache \
 && apk info -v | grep '^nginx-'
# The template names the container's resolvers (default.conf.template).
ENV NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER="^(BASTION_|NGINX_LOCAL_RESOLVERS)" \
    BASTION_DB_GATEWAY_WEB_URL=http://db-gateway:8091
COPY build/docker/nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /src/dist /usr/share/nginx/html
# nginx-unprivileged runs as UID 101 and listens on 8080.
USER 101
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
