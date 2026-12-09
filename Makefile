.PHONY: ci ci-full e2e docker-e2e stress-race fmt-check zero-deps vet gates test-race cross-lang cross-build

# Core local CI entrypoint (no Docker required; shared with .github/workflows/ci.yml & release.yml).
ci: zero-deps fmt-check vet gates test-race cross-lang cross-build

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
	go test -v -count=1 -run "TestA4|TestStatusTableAllowedValues|TestGlossaryAndTerminologyDiscipline" ./ledger/

test-race:
	go test -v -race -count=1 ./...

cross-lang:
	python3 sdk/python/test_weight_root_v2.py
	node --test worker/synapse_test.mjs

e2e:
	./scripts/ci/e2e_quickstart.sh

cross-build:
	GOOS=linux GOARCH=amd64 go build ./...
	GOOS=linux GOARCH=arm64 go build ./...
	GOOS=linux GOARCH=riscv64 go build ./...
	GOOS=windows GOARCH=amd64 go build ./...

docker-e2e:
	./scripts/ci/docker_e2e.sh

stress-race:
	go test -race -count=5 ./p2p ./sim ./ledger
