.PHONY: ci fmt-check zero-deps vet gates test-race cross-lang cross-build

# Local CI entrypoint matching .github/workflows/ci.yml
ci: zero-deps fmt-check vet gates test-race cross-lang cross-build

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
	go test -race -count=1 ./...

cross-lang:
	python3 sdk/python/test_weight_root_v2.py
	node --test worker/synapse_test.mjs

cross-build:
	GOOS=linux GOARCH=amd64 go build ./...
	GOOS=linux GOARCH=arm64 go build ./...
	GOOS=linux GOARCH=riscv64 go build ./...
	GOOS=windows GOARCH=amd64 go build ./...
