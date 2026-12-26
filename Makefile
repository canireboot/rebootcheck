BINARY := rebootcheck
VERSION := 0.1.1
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test release clean run

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/rebootcheck

test:
	go test -v -race ./...

release:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/rebootcheck
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/rebootcheck
	cd dist && sha256sum $(BINARY)-linux-amd64 $(BINARY)-linux-arm64 > SHA256SUMS

run: build
	./bin/$(BINARY)

clean:
	rm -rf bin dist
