BINARY := rebootcheck
VERSION := 0.1.1
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test release clean run check-static ci

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/rebootcheck

test:
	go test -v -race -count=1 ./...

check-static:
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted files:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	@if grep -q '^require' go.mod; then \
		echo "Error: go.mod must remain dependency-free (Go stdlib only)."; \
		exit 1; \
	fi
	sh -n scripts/install.sh
	for f in scripts/sandbox-*.sh; do bash -n "$$f"; done
	go vet ./...
	go test -count=1 ./internal/checks -run 'TestArchitectural|TestRepositoryPublicContracts'

ci: check-static test build release

release:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/rebootcheck
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/rebootcheck
	cd dist && sha256sum $(BINARY)-linux-amd64 $(BINARY)-linux-arm64 > SHA256SUMS

run: build
	./bin/$(BINARY)

clean:
	rm -rf bin dist
