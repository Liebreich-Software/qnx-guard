BINARY := bin/qnx-guard

.PHONY: all build test fixtures demo cross-compile clean

all: build test

build:
	@mkdir -p bin
	go build -trimpath -o $(BINARY) ./cmd/qnx-guard

fixtures:
	chmod +x scripts/build_fixtures.sh scripts/run_qemu_codelab.sh
	./scripts/build_fixtures.sh

test: fixtures
	go test -v -race -count=1 ./...

demo: build fixtures
	@mkdir -p output/vulnerable output/hardened
	./$(BINARY) audit ./examples/vulnerable_automotive_ecu --out-dir ./output/vulnerable
	./$(BINARY) audit ./examples/hardened_automotive_ecu --out-dir ./output/hardened --fail-on high
	./$(BINARY) migrate ./examples/legacy_qnx71_migration
	./$(BINARY) checksec ./examples/hardened_automotive_ecu/bin

cross-compile:
	@mkdir -p dist
	GOOS=linux   GOARCH=amd64 go build -trimpath -o dist/qnx-guard-linux-amd64   ./cmd/qnx-guard
	GOOS=linux   GOARCH=arm64 go build -trimpath -o dist/qnx-guard-linux-arm64   ./cmd/qnx-guard
	GOOS=darwin  GOARCH=arm64 go build -trimpath -o dist/qnx-guard-darwin-arm64  ./cmd/qnx-guard
	GOOS=windows GOARCH=amd64 go build -trimpath -o dist/qnx-guard-windows-amd64.exe ./cmd/qnx-guard
	@ls -lh dist/

clean:
	rm -rf bin dist output
