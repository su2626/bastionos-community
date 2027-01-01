#!/usr/local/bin/python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
"""Health of a witness that runs no OpenBao (ADR-0146).

The control planes ask a witness for /v1/sys/health on port 8200 and read
its version of BastionOS in a response header, as openbao/ha.sh announces
it. With an OpenBao of the operator's, the witness runs etcd only: this
answers the same question from the state of its etcd member, 200 when it
serves, 503 otherwise. Nothing else is served, and no secret is held but
the host's own certificate.
"""
import http.client
import http.server
import json
import os
import re
import ssl
import sys

ADDRESS = os.environ["BASTION_HA_ADDRESS"]
VERSION = os.environ.get("BASTION_VERSION", "")
CA = os.environ.get("BASTION_HA_TLS_CA", "/run/secrets/internal_ca")
CERT = os.environ.get("BASTION_HA_TLS_CERT", "/run/secrets/ha_node_cert")
KEY = os.environ.get("BASTION_HA_TLS_KEY", "/run/secrets/ha_node_key")
PORT = 8200
TIMEOUT = 3


def get(port, path):
    """GET over mutual TLS on this host: (status, body), None if no answer."""
    context = ssl.create_default_context(cafile=CA)
    context.load_cert_chain(CERT, KEY)
    connection = http.client.HTTPSConnection(ADDRESS, port, timeout=TIMEOUT, context=context)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read(4096)
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def etcd_serves():
    # serializable: this member alone, not the quorum of the cluster.
    answer = get(2379, "/health?serializable=true")
    if answer is None or answer[0] != 200:
        return False
    try:
        return json.loads(answer[1]).get("health") == "true"
    except ValueError:
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = TIMEOUT
    server_version = "bastionos-witness"
    sys_version = ""

    def do_GET(self):
        if self.path.split("?", 1)[0] != "/v1/sys/health":
            self.answer(404)
            return
        self.answer(200 if etcd_serves() else 503)

    def answer(self, status):
        self.send_response(status)
        if re.fullmatch(r"[A-Za-z0-9._+-]+", VERSION):
            self.send_header("X-BastionOS-Version", VERSION)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        """No access log: a probe every 20 seconds from each full host."""


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self):
        connection, peer = super().get_request()
        # The handshake is made by the request's own thread: a peer that
        # says nothing never holds the others.
        connection.settimeout(TIMEOUT)
        return self.context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False), peer

    def handle_error(self, request, client_address):
        """A failed handshake or a peer that left: nothing to say."""


def serve():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT, KEY)
    server = Server((ADDRESS, PORT), Handler)
    server.context = context
    server.serve_forever()


if __name__ == "__main__":
    if sys.argv[1:] == ["check"]:
        result = get(PORT, "/v1/sys/health")
        sys.exit(0 if result is not None and result[0] == 200 else 1)
    serve()
