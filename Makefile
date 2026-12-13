# BastionOS developer entry points. Every target is also run by CI.
GO_MODULES := libs/go/platform services/controlplane services/ssh-gateway services/db-gateway services/web-browser
GO_SERVICES := controlplane ssh-gateway db-gateway
VERSION ?= 0.0.0-dev
COMPOSE := docker compose -f deploy/compose/compose.yaml
KUBERNETES_VERSION ?= 1.31.0

.PHONY: all lint test build web images dev-license-image up down helm secrets-scan clean

all: lint test build

lint: ## Go vet + golangci-lint, ESLint, TypeScript
	@for m in $(GO_MODULES); do (cd $$m && go vet ./... && golangci-lint run --config $(CURDIR)/.golangci.yml ./...) || exit 1; done
	cd web && npm run lint && npm run typecheck

test: ## Unit tests (Go with race detector, Vitest)
	@for m in $(GO_MODULES); do (cd $$m && go test -race -count=1 ./...) || exit 1; done
	cd web && npm test

build: ## Build Go binaries into bin/
	@for s in $(GO_SERVICES); do CGO_ENABLED=0 go build -trimpath -o bin/$$s ./services/$$s/cmd/$$s || exit 1; done

web: ## Build the web UI
	cd web && npm ci --ignore-scripts && npm run build

images: ## Build all OCI images
	@for s in $(GO_SERVICES); do docker build -f build/docker/go-service.Dockerfile --build-arg SERVICE=$$s --build-arg VERSION=$(VERSION) -t bastionos/$$s:dev . || exit 1; done
	docker build -f build/docker/web.Dockerfile -t bastionos/web:dev .
	docker build -f build/docker/web-browser.Dockerfile --build-arg VERSION=$(VERSION) -t bastionos/web-browser:dev .

dev-license-image: ## Build a control plane image that accepts the development license (ADR-0081); never for an installation
	docker build -f build/docker/go-service.Dockerfile --build-arg SERVICE=controlplane --build-arg VERSION=$(VERSION) --build-arg GO_TAGS=devlicense -t bastionos/controlplane:dev .

up: images ## Start the development stack
	./scripts/dev-secrets.sh
	$(COMPOSE) up -d --no-build --wait

down: ## Stop the development stack (keeps volumes)
	$(COMPOSE) down

helm: ## Lint and render the Helm chart
	helm lint deploy/helm/bastionos --strict --kube-version $(KUBERNETES_VERSION)
	helm template dev deploy/helm/bastionos --kube-version $(KUBERNETES_VERSION) -f deploy/helm/bastionos/ci/full-values.yaml | kubeconform -strict -summary -kubernetes-version $(KUBERNETES_VERSION)

secrets-scan: ## gitleaks over the working tree and history
	gitleaks git . --no-banner --redact

clean:
	rm -rf bin web/dist
