.DEFAULT_GOAL := help

.PHONY: help build clean ci ci-full e2e docker-e2e stress-race fault-test fmt-check zero-deps vet gates changelog-check test-race test-race-regular test-race-large test-scale cross-lang cross-build

GOTESTFLAGS    ?=
EXPECTED_GATES ?= 4
E2E_PORT       ?= 18090

BUILD_VERSION  := $(shell (git describe --tags --always --dirty 2>/dev/null || echo dev) | sed 's/^v//')
BUILD_COMMIT   := $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
BUILD_LDFLAGS  := -s -w -buildid= -X github.com/noegesis/noegesis/p2p.BuildVersion=$(BUILD_VERSION) -X github.com/noegesis/noegesis/p2p.BuildCommit=$(BUILD_COMMIT)
CMD_BINS       := noegesis-node noegesis-wallet noegesis-verify-proof noegesis-miner noegesis-eval noegesis-import noegesis-sim

help:
	@echo "Noegesis Makefile — available targets:"
	@echo ""
	@echo "  make help         Show this help summary (default target)."
	@echo "  make build        Build all 7 cmd/* binaries into ./bin/ with release ldflags (~5s; requires Go 1.27.0+, toolchain go1.27.2)."
	@echo "  make clean        Remove ./bin/ and local noegesis:ci-check Docker image if present."
	@echo "  make ci           Core CI: zero-deps, fmt-check, vet, gates, test-race, test-scale, cross-lang, cross-build (~2-3 min; requires Go 1.27.0+, python3, node 22+)."
	@echo "  make e2e          Closed-loop simulator + README Quick Start E2E via scripts/ci/e2e_quickstart.sh (~1 min; requires Go 1.27.0+, python3, curl; override ports via E2E_PORT=18090)."
	@echo "  make docker-e2e   Docker scratch image + 3-node PEX & Wire v11 BFT Compose clusters via scripts/ci/docker_e2e.sh (~1-2 min; requires Docker, python3)."
	@echo "  make ci-full      Full parity with .github/workflows/ci.yml (linux/amd64): ci + e2e + docker-e2e (~3-4 min)."
	@echo "  make stress-race  Run five independent -race passes on ./p2p ./sim ./ledger (25m per package per pass; requires Go 1.27.0+)."
	@echo "  make fault-test   Run T5/T9 multi-process fault tests (legacy and Wire v11) with -race and strict pass/no-skip coverage guard (requires Go 1.27.0+, python3)."
	@echo ""
	@echo "Individual sub-targets & options:"
	@echo "  zero-deps | fmt-check | vet | gates | test-race | test-scale | cross-lang | cross-build"
	@echo "  GOTESTFLAGS=-v    Pass extra flags to 'go test' in test-race (CI sets GOTESTFLAGS=-v)."
	@echo "  E2E_PORT=18090    Base loopback port for make e2e (uses E2E_PORT and E2E_PORT+1)."

build:
	@set -e; \
	mkdir -p ./bin; \
	for bin in $(CMD_BINS); do \
		echo "Building ./bin/$$bin (version=$(BUILD_VERSION), commit=$(BUILD_COMMIT))..."; \
		go build -trimpath -ldflags="$(BUILD_LDFLAGS)" -o "./bin/$$bin" "./cmd/$$bin"; \
	done

clean:
	rm -rf ./bin
	@if command -v docker >/dev/null 2>&1; then \
		docker image rm -f noegesis:ci-check >/dev/null 2>&1 || true; \
	fi

# Core local CI entrypoint (no Docker required; shared with .github/workflows/ci.yml & release.yml).
ci: zero-deps fmt-check vet gates changelog-check test-race test-scale cross-lang cross-build

# Full CI parity with .github/workflows/ci.yml (linux/amd64): core CI + Quick Start E2E + Docker Compose clusters.
ci-full: ci e2e docker-e2e

zero-deps:
	test ! -f go.sum
	test "$$(go list -m all | wc -l | tr -d ' ')" -eq 1

fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files (run 'gofmt -w .'):"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

vet:
	go vet ./...

gates:
	@out="$$(mktemp)"; \
	trap 'rm -f "$$out"' EXIT; \
	rc=0; \
	go test -v -count=1 -run "TestA4|TestStatusTableAllowedValues|TestGlossaryAndTerminologyDiscipline" ./ledger/ >"$$out" 2>&1 || rc=$$?; \
	cat "$$out"; \
	if [ "$$rc" -ne 0 ]; then exit "$$rc"; fi; \
	passed="$$(grep -c '^--- PASS: ' "$$out" || true)"; \
	if [ "$$passed" -lt "$(EXPECTED_GATES)" ]; then \
		echo "ERROR: make gates passed only $$passed test(s), expected at least $(EXPECTED_GATES) (preventing silent empty-run)." >&2; \
		exit 1; \
	fi; \
	echo "make gates verified $$passed/$(EXPECTED_GATES) mandatory gate tests."

changelog-check:
	./scripts/ci/check_changelog.sh

test-race test-race-regular:
	# Exercise the full-size TCP fixtures with production timing before race instrumentation.
	go test $(GOTESTFLAGS) -count=1 -run '^TestAuditR17B1_' ./p2p
	GOTESTFLAGS="$(GOTESTFLAGS)" ./scripts/ci/run_split_tests.sh $(@:test-%=%)

test-race-large:
	GOTESTFLAGS="$(GOTESTFLAGS)" ./scripts/ci/run_split_tests.sh race-large

test-scale:
	GOTESTFLAGS="$(GOTESTFLAGS)" ./scripts/ci/run_split_tests.sh scale

cross-lang:
	@command -v python3 >/dev/null 2>&1 || { echo "cross-lang requires python3 (install Python 3.9+ / 3.12)" >&2; exit 2; }
	@command -v node >/dev/null 2>&1 || { echo "cross-lang requires node (install Node.js 22+)" >&2; exit 2; }
	python3 sdk/python/test_weight_root_v2.py
	python3 scripts/ci/check_distribution_v12.py
	node scripts/ci/check_distribution_v12.mjs
	node --test worker/synapse_test.mjs

e2e:
	@command -v python3 >/dev/null 2>&1 || { echo "e2e requires python3" >&2; exit 2; }
	@command -v curl >/dev/null 2>&1 || { echo "e2e requires curl" >&2; exit 2; }
	E2E_PORT="$(E2E_PORT)" ./scripts/ci/e2e_quickstart.sh

cross-build:
	GOOS=linux GOARCH=amd64 go build ./...
	GOOS=linux GOARCH=arm64 go build ./...
	GOOS=linux GOARCH=riscv64 go build ./...
	GOOS=windows GOARCH=amd64 go build ./...

docker-e2e:
	@command -v docker >/dev/null 2>&1 || { echo "docker-e2e requires Docker (you can skip it and run: make ci e2e)" >&2; exit 2; }
	@command -v python3 >/dev/null 2>&1 || { echo "docker-e2e requires python3" >&2; exit 2; }
	./scripts/ci/docker_e2e.sh

stress-race:
	GOTESTFLAGS="$(GOTESTFLAGS)" ./scripts/ci/run_split_tests.sh stress-race

fault-test:
	@command -v python3 >/dev/null 2>&1 || { echo "fault-test requires python3" >&2; exit 2; }
	GOTESTFLAGS="$(GOTESTFLAGS)" ./scripts/ci/run_fault_tests.sh
