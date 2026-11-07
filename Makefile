VERSION ?= $(patsubst v%,%,$(shell git describe --tags --always --dirty 2>/dev/null || echo dev))

.PHONY: build test vet bench fuzz sigma-sync check docker up down demo

build:
	go build -trimpath -ldflags "-X main.version=$(VERSION)" -o bin/tempeh ./cmd/tempeh

test:
	go test -race ./...

vet:
	gofmt -l . | (! grep .) && go vet ./...

bench:
	go test ./internal/bench/ -bench . -run x

# Every fuzz target for FUZZTIME (30s) each.
fuzz:
	scripts/fuzz.sh

# Download the SigmaHQ webserver/proxy rules into rules/sigma/sigmahq.
sigma-sync: build
	bin/tempeh sigma sync -dest rules/sigma/sigmahq

# Validate the repository's policies and rules with a local config.
check: build
	bin/tempeh check -config deploy/tempeh.local.yaml

docker:
	docker build --build-arg VERSION=$(VERSION) -t tempeh:$(VERSION) -t tempeh:dev .

up:
	docker compose up -d --build

down:
	docker compose down

demo:
	scripts/demo.sh http://localhost:8080
	docker compose exec tempeh tempeh ctl events -n 15
