SHELL := /usr/bin/env bash
CRD := https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json
KUBECONFORM := kubeconform -strict -summary -schema-location default -schema-location '$(CRD)' -ignore-missing-schemas

.DEFAULT_GOAL := help
.PHONY: help validate opa-fmt opa-test kyverno yamllint actionlint precommit clean

help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

validate: opa-fmt opa-test kyverno yamllint actionlint ## Run full local validation

opa-fmt: ## Fail if any Rego policy is not gofmt-clean
	@out=$$(opa fmt --list policies/opa); \
	if [[ -n "$$out" ]]; then \
		echo "opa fmt needed on:"; echo "$$out"; \
		echo "run 'opa fmt -w policies/opa' to fix"; exit 1; \
	fi
	@echo "opa fmt OK"

opa-test: ## Run the Rego policy unit tests
	@opa test policies/opa/

kyverno: ## Schema-validate the Kyverno ClusterPolicies
	@$(KUBECONFORM) policies/kyverno/*.yaml

yamllint: ## Lint every plain-YAML source
	@yamllint -c .yamllint.yaml .

actionlint: ## Lint GitHub Actions workflows (skipped if binary absent)
	@if command -v actionlint >/dev/null 2>&1; then \
		actionlint; \
		echo "actionlint OK"; \
	else \
		echo "actionlint not installed; skipped (enforced by the CI actionlint job)"; \
	fi

precommit: ## Run the full pre-commit hook suite locally
	@pre-commit run --all-files

clean: ## Remove scan artifacts
	@rm -f *.sarif kubeconform.tar.gz
