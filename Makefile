GO ?= go
BIN ?= bin

.PHONY: all build test vet lint demo coverage vuln clean

all: test lint build

build:
	mkdir -p $(BIN)
	$(GO) build -o $(BIN)/mint ./cmd/mint
	$(GO) build -o $(BIN)/resource ./cmd/resource
	$(GO) build -o $(BIN)/demo ./cmd/demo

test:
	$(GO) test -race ./...

coverage:
	$(GO) test -race -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

vet:
	$(GO) vet ./...

lint: vet
	golangci-lint run ./...

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

demo:
	$(GO) run ./cmd/demo

clean:
	rm -rf $(BIN) data coverage.out
