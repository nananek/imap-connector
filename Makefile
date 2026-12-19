GO ?= go

.PHONY: build test vet check fmt

build:
	$(GO) build -trimpath -o bin/imap-connector ./cmd/imap-connector

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

check: vet test
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/imap-connector ./cmd/imap-connector
