# BastionOS deployment bundle (ADR-0095): the files an installation needs
# and nothing else - no source code, no executable. It is never run: the
# `bastionos` CLI and install.sh copy /bundle out of it (docker create, then
# docker cp), so the bundle of a version is published, pulled and signed
# exactly like that version's images.
#
#   docker buildx build -f build/docker/installer.Dockerfile \
#     --build-arg VERSION=1.4.0 -t ghcr.io/su2626/bastionos/installer:1.4.0 .
FROM scratch

ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="BastionOS installer bundle" \
      org.opencontainers.image.description="Deployment bundle of BastionOS (Compose files, OpenBao configuration, operating scripts); no source code" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.url="https://bastion-os.com" \
      com.bastion-os.bundle="1"

COPY deploy/install/bastionos /bundle/bastionos
COPY deploy/compose/compose.yaml \
     deploy/compose/compose.registry.yaml \
     deploy/compose/compose.external-openbao.yaml \
     deploy/compose/compose.external-s3.yaml \
     deploy/compose/compose.premium.yaml \
     deploy/compose/compose.premium-registry.yaml \
     deploy/compose/compose.ha.yaml \
     deploy/compose/compose.relay.yaml \
     deploy/compose/compose.demo-ldap.yaml \
     deploy/compose/compose.tls.yaml \
     deploy/compose/compose.enterprise.yaml \
     deploy/compose/compose.enterprise-modules.yaml \
     deploy/compose/compose.ha-hosts.yaml \
     deploy/compose/compose.ha-hosts-modules.yaml \
     deploy/compose/compose.ha-bundled.yaml \
     deploy/compose/compose.ha-bundled-tls.yaml \
     deploy/compose/compose.ha-bundled-proxy.yaml \
     deploy/compose/compose.ha-bundled-external-s3.yaml \
     deploy/compose/compose.ha-bundled-external-openbao.yaml \
     deploy/compose/compose.ha-witness.yaml \
     deploy/compose/compose.ha-witness-external-openbao.yaml \
     /bundle/deploy/compose/
COPY deploy/compose/tls/ /bundle/deploy/compose/tls/
COPY deploy/compose/openbao/ /bundle/deploy/compose/openbao/
COPY deploy/compose/seaweedfs/ /bundle/deploy/compose/seaweedfs/
COPY deploy/compose/haproxy/ /bundle/deploy/compose/haproxy/
COPY deploy/openbao/policies/ /bundle/deploy/openbao/policies/
COPY scripts/dev-secrets.sh \
     scripts/compose-backup.sh \
     scripts/compose-restore.sh \
     scripts/backup-passphrase.sh \
     scripts/demo-ldap.sh \
     /bundle/scripts/
COPY docs/integrations/OPENBAO.md \
     docs/deployment/BACKUP-RESTORE.md \
     docs/deployment/RECORDING-STORAGE.md \
     docs/deployment/DEPLOYMENT-AND-HA.md \
     docs/deployment/HA-TWO-HOSTS.md \
     docs/guides/GETTING-STARTED.md \
     docs/guides/CONNECTING.md \
     /bundle/docs/

# Never run, but no image of the project names root (Trivy DS002).
USER 65532:65532
