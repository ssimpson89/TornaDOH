VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: build linux test snapshot release clean

build:
	$(GOBUILD) -o tornadoh .

# Quick static Linux binaries in bin/. Copy one to the server and go.
linux:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/tornadoh-linux-amd64 .
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o bin/tornadoh-linux-arm64 .

test:
	go vet ./...
	go test -race ./...

# Full cross-platform archives + checksums in dist/, nothing published.
snapshot:
	goreleaser release --snapshot --clean

# Tag first (git tag v0.1.0), then this builds and publishes the release.
release:
	goreleaser release --clean

clean:
	rm -rf tornadoh bin dist
