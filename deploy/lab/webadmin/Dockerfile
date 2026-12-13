# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# The web administration interface of the test lab (ADR-0125).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOWORK=off go build -trimpath -o /webadmin .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /webadmin /webadmin
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/webadmin"]
