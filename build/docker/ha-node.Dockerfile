# syntax=docker/dockerfile:1.7
# The replicated shared services of a highly available installation
# ("everything included", ADR-0146): PostgreSQL run by Patroni, and etcd,
# which Patroni elects its leader in. One image for both: a witness host
# runs its etcd only. Context: repository root.
#
# PostgreSQL is the Alpine image the single host already runs, so that its
# data directory moves to the cluster as it is (same collation library,
# same user). Python comes from the Alpine release of the same base.
FROM python:3.13-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS python
COPY build/docker/ha-node/requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/patroni \
 && /opt/patroni/bin/pip install --no-cache-dir --no-deps -r /tmp/requirements.txt \
 && /opt/patroni/bin/pip check \
 && /opt/patroni/bin/pip uninstall -y pip

FROM gcr.io/etcd-development/etcd:v3.6.18@sha256:476376559da943bafe3b507f7066837a7d8e056bac011e81ccea36b1629055e3 AS etcd

FROM postgres:17-alpine@sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7
ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="bastionos-ha-node" \
      org.opencontainers.image.vendor="BastionOS" \
      org.opencontainers.image.url="https://bastion-os.com" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=python /usr/local/bin/python3.13 /usr/local/bin/python3.13
COPY --from=python /usr/local/lib/libpython3.13.so.1.0 /usr/local/lib/libpython3.13.so.1.0
COPY --from=python /usr/local/lib/python3.13 /usr/local/lib/python3.13
COPY --from=python /opt/patroni /opt/patroni
COPY --from=etcd /usr/local/bin/etcd /usr/local/bin/etcdctl /usr/local/bin/
COPY --chmod=0755 build/docker/ha-node/etcd.sh /usr/local/bin/bastionos-etcd
COPY --chmod=0755 build/docker/ha-node/patroni.sh /usr/local/bin/bastionos-patroni
COPY --chmod=0755 build/docker/ha-node/witness-health.py /usr/local/bin/bastionos-witness-health
RUN ln -s python3.13 /usr/local/bin/python3 && ln -s python3.13 /usr/local/bin/python \
 && /opt/patroni/bin/patroni --version && etcd --version >/dev/null \
 && mkdir -p /var/lib/etcd && chown postgres:postgres /var/lib/etcd && chmod 700 /var/lib/etcd \
 && rm -f /usr/local/bin/gosu
# Both services run as the postgres user (uid 70, as the bundled
# PostgreSQL's data directory); nothing here changes user, so the base
# image's gosu is removed.
USER postgres
ENTRYPOINT ["/usr/local/bin/bastionos-patroni"]
