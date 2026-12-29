GO ?= go
BIN_DIR ?= bin

.PHONY: all build test vet fuzz demo clean bundle cross-build portfolio-demo

all: vet test build

vet:
	$(GO) vet ./...

test:
	$(GO) test -v ./...

test-race:
	$(GO) test -race -v ./...

fuzz:
	$(GO) test -fuzz=FuzzVerifyEnvelopeNeverPanics -fuzztime=5s ./security

build:
	./scripts/build-all.sh

demo: build
	./scripts/demo-e2e.sh

bundle: build
	./scripts/make-airgap-bundle.sh
	./$(BIN_DIR)/openpqc verify-bundle --bundle openpqc-airgap-bundle-v1.0.0.zip

cross-build:
	./scripts/cross-build.sh

clean:
	rm -rf $(BIN_DIR) demo-output releases openpqc-airgap-bundle-*.zip examples/migbench-100
