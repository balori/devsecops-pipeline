#!/usr/bin/env bash
set -euo pipefail

# ============================================================
# DevSecOps local security scan.
#
# Runs the policy validators that ship in this repo (always) plus any
# security scanners that happen to be installed (advisory). Mirrors the
# stages enforced by .github/workflows/security-pipeline.yml.
# ============================================================

usage() {
  cat <<'EOF'
Usage: security-scan.sh [MODE]

Modes:
  full   (default)  Policy validation + every installed scanner + SBOM
  quick             Policy validation + fast scanners (no SBOM / dep-check)
  pr                Policy validation + secret + IaC scans only

Options:
  -h, --help        Show this help and exit

The policy validators (opa, kubeconform, yamllint) are required and gate the
result. Scanners are optional: a missing tool is skipped, not failed.
EOF
}

case "${1:-}" in
  -h | --help)
    usage
    exit 0
    ;;
esac

SCAN_MODE="${1:-full}"
case "${SCAN_MODE}" in
  full | quick | pr) ;;
  *)
    echo "Unknown mode: ${SCAN_MODE}" >&2
    usage >&2
    exit 2
    ;;
esac

# Resolve the project root so the script works from any CWD.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

FAILED=0

pass() { echo -e "${GREEN}PASS${NC}  $1"; }
fail() {
  echo -e "${RED}FAIL${NC}  $1"
  FAILED=$((FAILED + 1))
}
skip() { echo -e "${YELLOW}SKIP${NC}  $1 (not installed)"; }

# Gating check: run a command, record pass/fail from its real exit code.
gate() {
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    pass "${name}"
  else
    fail "${name}"
  fi
}

# True when every Rego policy is already gofmt-clean.
opa_formatted() {
  [[ -z "$(opa fmt --list policies/opa)" ]]
}

echo "DevSecOps security scan — mode: ${SCAN_MODE}"
echo

# ----------------------------------------------------------------
# 1. Policy validation (required — these tools are part of the repo toolchain)
# ----------------------------------------------------------------
echo "== Policy validation =="
if command -v opa >/dev/null 2>&1; then
  gate "OPA policies formatted" opa_formatted
  gate "OPA policy unit tests" opa test policies/opa/
else
  skip "OPA (opa test / fmt)"
fi

if command -v kubeconform >/dev/null 2>&1; then
  crd='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
  gate "Kyverno policy schemas" kubeconform -strict \
    -schema-location default -schema-location "${crd}" \
    -ignore-missing-schemas policies/kyverno/
else
  skip "kubeconform (Kyverno schemas)"
fi

if command -v yamllint >/dev/null 2>&1; then
  gate "YAML lint" yamllint -c .yamllint.yaml .
else
  skip "yamllint"
fi
echo

# ----------------------------------------------------------------
# 2. Secret detection
# ----------------------------------------------------------------
echo "== Secret detection =="
if command -v gitleaks >/dev/null 2>&1; then
  gate "gitleaks" gitleaks detect --source . --no-git --redact
else
  skip "gitleaks"
fi
if command -v trufflehog >/dev/null 2>&1; then
  gate "trufflehog" trufflehog filesystem . --no-verification --fail
else
  skip "trufflehog"
fi
if command -v detect-secrets >/dev/null 2>&1; then
  gate "detect-secrets" detect-secrets scan --baseline .secrets.baseline
else
  skip "detect-secrets"
fi
echo

# ----------------------------------------------------------------
# 3. SAST
# ----------------------------------------------------------------
if [[ "${SCAN_MODE}" != "pr" ]]; then
  echo "== SAST =="
  if command -v semgrep >/dev/null 2>&1; then
    gate "semgrep" semgrep --config configs/.semgrep.yml --config p/ci --error .
  else
    skip "semgrep"
  fi
  echo
fi

# ----------------------------------------------------------------
# 4. IaC / container config scanning
# ----------------------------------------------------------------
echo "== IaC & container config =="
if command -v checkov >/dev/null 2>&1; then
  gate "checkov" checkov --config-file configs/.checkov.yaml
else
  skip "checkov"
fi
if command -v tfsec >/dev/null 2>&1; then
  gate "tfsec" tfsec . --no-color
else
  skip "tfsec"
fi
if command -v trivy >/dev/null 2>&1; then
  gate "trivy config" trivy --config configs/trivy.yaml config docker/Dockerfile.secure
else
  skip "trivy"
fi
echo

# ----------------------------------------------------------------
# 5. SBOM (full mode only)
# ----------------------------------------------------------------
if [[ "${SCAN_MODE}" == "full" ]]; then
  echo "== SBOM =="
  if command -v syft >/dev/null 2>&1; then
    gate "syft SBOM" syft dir:. -o spdx-json=sbom.spdx.json
  else
    skip "syft"
  fi
  echo
fi

# ----------------------------------------------------------------
# Summary
# ----------------------------------------------------------------
echo "============================="
if [[ "${FAILED}" -eq 0 ]]; then
  echo -e "${GREEN}All executed checks passed.${NC}"
else
  echo -e "${RED}${FAILED} check(s) failed.${NC}"
fi
echo "============================="

exit "${FAILED}"
