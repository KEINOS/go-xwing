.PHONY: check test test-go lint lint-fix lint-go-fix lint-go-no-fix

check: lint
	@$(MAKE) --no-print-directory test-go

test: lint-fix
	@$(MAKE) --no-print-directory test-go

test-go:
	$(call quiet,go test -cover -race ./...,Go tests)

lint: lint-go-no-fix

lint-fix: lint-go-fix

lint-go-fix:
	$(call quiet,golangci-lint run --fix ./...,Go lint (fix))

lint-go-no-fix:
	$(call quiet,golangci-lint run ./...,Go lint)

define quiet
@log=$$(mktemp) || exit $$?; \
trap 'rm -f "$$log"' EXIT; \
if $(1) >"$$log" 2>&1; then \
	printf '%s: OK\n' '$(2)'; \
else \
	status=$$?; \
	printf '%s: FAILED\n' '$(2)' >&2; \
	cat "$$log" >&2; \
	exit "$$status"; \
fi
endef
