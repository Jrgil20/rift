.PHONY: fmt vet lint test race build bench gate0 clean

BIN_DIR := bin
BIN := $(BIN_DIR)/rift

fmt:
	@test -z "$$(gofmt -l .)" || (echo "Unformatted files:"; gofmt -l .; exit 1)

vet:
	go vet ./...

lint:
	golangci-lint run ./...

test:
	go test -count=1 -timeout 60s ./...

race:
	go test -race -count=1 -timeout 60s ./...

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -o $(BIN) ./cmd/rift

bench:
	go test -bench=. -benchmem -run='^$$' ./bench/...

gate0: fmt vet lint race build

clean:
	rm -rf $(BIN_DIR)
