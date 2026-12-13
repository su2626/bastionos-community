# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# The Proxmox VE simulator of the test lab (deploy/lab/hypervisors).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOWORK=off go build -trimpath -o /proxmox-sim .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /proxmox-sim /proxmox-sim
USER nonroot:nonroot
EXPOSE 8006
ENTRYPOINT ["/proxmox-sim"]
