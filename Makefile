GO ?= go
BIN ?= bin

.PHONY: all build test vet lint demo clean

all: test lint build

build:
	mkdir -p $(BIN)
	$(GO) build -o $(BIN)/mint ./cmd/mint
	$(GO) build -o $(BIN)/resource ./cmd/resource
	$(GO) build -o $(BIN)/demo ./cmd/demo

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

lint: vet
	golangci-lint run ./...

demo:
	$(GO) run ./cmd/demo

clean:
	rm -rf $(BIN) data coverage.out
