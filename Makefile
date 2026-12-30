VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/joeg-ita/chark/internal/version.Version=$(VERSION)

# Database of the tests: started by make db-up, or an existing one.
export CHARK_TEST_DATABASE_URL ?= postgres://chark:chark@127.0.0.1:55432/chark?sslmode=disable

.PHONY: helm-test docs docs-serve screenshots vuln lint-ci release-test proto db-up db-down image image-test build check test race cover crypto-coverage crypto-apis lint fmt clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/chark ./cmd/chark-server

# Everything a finished task must pass, run side by side. The database must be up.
check:
	@$(MAKE) --no-print-directory -j3 --output-sync=target lint test race cover

# -count=1: a cached result would hide that the database is not there.
test:
	go test -count=1 ./...

race:
	go test -race ./...

cover:
	./scripts/cover.sh

# How many of the names of the crypto libraries source-crypto recognizes. LIB=openssl also lists
# those that it does not. make test fails if one becomes less than "min" in libraries.yaml.
LIB ?= 1
crypto-coverage:
	@CHARK_API_COVERAGE=$(LIB) go test -count=1 -v -run 'TestCoverage$$' ./internal/apicoverage

# Writes the names again from the published packages. Uses the network.
crypto-apis:
	go run ./cmd/chark-apis

lint:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run make fmt" && exit 1)

db-up:
	./scripts/db.sh up

db-down:
	./scripts/db.sh down

image:
	docker build --build-arg VERSION=$(VERSION) -t chark-server .

# Apart from check because it builds the image and needs docker.
image-test: build
	VERSION=$(VERSION) ./scripts/image-test.sh

# The Helm chart, against the schemas of Kubernetes and chark-server itself. Uses the network.
helm-test:
	./scripts/helm-test.sh

# Known vulnerabilities in the code that chark calls. Uses the network.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

# The scripts and the workflows. Uses the network the first time; needs shellcheck.
lint-ci:
	shellcheck scripts/*.sh
	go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12

# What the workflow of the releases does, without publishing. Needs the database.
release-test:
	./scripts/release-test.sh

# Documentation site, see docs/README.md. Needs the packages of docs/requirements.txt.
docs:
	cd docs && mkdocs build --strict

# The images of the web interface in the documentation. Needs Chrome and the database.
screenshots:
	mkdir -p docs/content/assets/ui
	CHARK_SCREENSHOTS=$(CURDIR)/docs/content/assets/ui go test -count=1 -run TestScreenshots ./internal/cli

DOCS_ADDR ?= 127.0.0.1:8000
docs-serve:
	cd docs && mkdocs serve -a $(DOCS_ADDR)

fmt:
	gofmt -w .

clean:
	rm -rf bin dist docs/site

# Needs protoc, protoc-gen-go and protoc-gen-go-grpc; the result is in git.
proto:
	protoc --go_out=. --go_opt=module=github.com/joeg-ita/chark --go-grpc_out=. --go-grpc_opt=module=github.com/joeg-ita/chark pkg/plugin/external/pluginpb/plugin.proto
