VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/joeg-ita/chark/internal/version.Version=$(VERSION)

.PHONY: build check test race cover lint fmt clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/chark ./cmd/chark

# Everything a finished task must pass.
check: lint test race cover

test:
	go test ./...

race:
	go test -race ./...

cover:
	./scripts/cover.sh

lint:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run make fmt" && exit 1)

fmt:
	gofmt -w .

clean:
	rm -rf bin
