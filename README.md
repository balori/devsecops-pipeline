# DevSecOps Pipeline

Shift-left security pipeline integrating secret detection, SAST, SCA, container
scanning, IaC scanning, admission-time policy, DAST, and runtime protection for
**AWS** and **Azure** workloads.

For this repo the policies and their validators **are** the deliverable: the
OPA/Kyverno policies are real and machine-checked, and `make validate` runs the
same gate as CI (see [Validation](#validation)).

## Pipeline Stages

```
Pre-commit → SAST → SCA → Container Scan → IaC Scan → Registry Scan → Deploy Gate → DAST → Runtime
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    DevSecOps Pipeline                        │
├─────────────────────────────────────────────────────────────┤
│  PRE-COMMIT                                                  │
│  ┌──────────┐  ┌──────────┐  ┌───────────────┐              │
│  │truffleHog│  │ gitleaks │  │detect-secrets │              │
│  └──────────┘  └──────────┘  └───────────────┘              │
├─────────────────────────────────────────────────────────────┤
│  CI PIPELINE                                                 │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐   │
│  │ SonarQube│→ │  Snyk    │→ │  Trivy   │→ │ Checkov  │   │
│  │ (SAST)   │  │  (SCA)   │  │(Container│  │(IaC Scan)│   │
│  └──────────┘  └──────────┘  │  Scan)   │  └──────────┘   │
│                              └──────────┘                   │
├─────────────────────────────────────────────────────────────┤
│  REGISTRY                                                    │
│  ┌──────────────────────┐  ┌──────────────────────┐         │
│  │ AWS ECR Scanning     │  │ Azure ACR Defender   │         │
│  │ (continuous)         │  │ (continuous)         │         │
│  └──────────────────────┘  └──────────────────────┘         │
├─────────────────────────────────────────────────────────────┤
│  DEPLOYMENT GATES                                            │
│  ┌──────────┐  ┌──────────┐                                 │
│  │ OPA Gate │  │ Kyverno  │                                 │
│  │ (Rego)   │  │ Policies │                                 │
│  └──────────┘  └──────────┘                                 │
├─────────────────────────────────────────────────────────────┤
│  RUNTIME                                                     │
│  ┌──────────┐  ┌──────────┐  ┌──────────────┐              │
│  │  Falco   │  │GuardDuty │  │Azure Defender│              │
│  │ (K8s)    │  │  (AWS)   │  │   (Azure)    │              │
│  └──────────┘  └──────────┘  └──────────────┘              │
└─────────────────────────────────────────────────────────────┘
```

> ⚡ Open `architecture.drawio` for the full interactive diagram.

## Repository Layout

```text
05-devsecops-pipeline/
├── policies/
│   ├── opa/                         # Rego admission policies + unit tests
│   │   ├── lib/kubernetes.rego      # shared pod/container accessors
│   │   ├── deny_latest_tag.rego            (+ _test.rego)
│   │   ├── require_resource_limits.rego    (+ _test.rego)
│   │   ├── require_run_as_non_root.rego    (+ _test.rego)
│   │   └── require_labels.rego             (+ _test.rego)
│   └── kyverno/                     # Kyverno ClusterPolicies (kubeconform-valid)
│       ├── require-labels.yaml
│       ├── disallow-privileged.yaml
│       ├── require-non-root.yaml
│       └── require-signed-images.yaml      # keyless Cosign verifyImages
├── configs/                         # Scanner configuration
│   ├── trivy.yaml
│   ├── .trivyignore                 # justified, expiring suppressions
│   ├── .semgrep.yml                 # custom SAST rules
│   └── .checkov.yaml
├── docker/
│   └── Dockerfile.secure            # hardened, distroless, non-root reference
├── docs/
│   └── compliance-mapping.md        # SOC2 / PCI-DSS / HIPAA / NIST mapping
├── scripts/
│   └── security-scan.sh             # local scan runner (mirrors CI stages)
├── .github/workflows/
│   ├── security-pipeline.yml        # the 9-stage security gate
│   └── validate.yml                 # policy + lint validation (CI == make validate)
├── .pre-commit-config.yaml          # secret + IaC hooks
├── .secrets.baseline                # detect-secrets baseline
├── .env.example                     # config template (no real secrets)
├── .yamllint.yaml
└── Makefile                         # `make validate`
```

## Tools Map

| Phase | Tool | AWS | Azure |
|-------|------|-----|-------|
| **Secret Detection** | truffleHog, gitleaks, detect-secrets | ✅ | ✅ |
| **SAST** | SonarQube, Semgrep | ✅ | ✅ |
| **SCA** | Snyk, OWASP DC | ✅ | ✅ |
| **Container Scan** | Trivy, Dockle | ✅ | ✅ |
| **IaC Scan** | Checkov, tfsec | ✅ | ✅ |
| **Registry Scan** | ECR Scan / ACR Defender | ✅ | ✅ |
| **Admission Control** | OPA, Kyverno | ✅ | ✅ |
| **DAST** | OWASP ZAP | ✅ | ✅ |
| **Runtime** | Falco, GuardDuty, Defender | ✅ | ✅ |
| **Compliance** | Security Hub / Security Center | ✅ | ✅ |
| **SBOM** | Syft, Grype | ✅ | ✅ |

## Policies

Each intent is enforced twice: an **OPA/Rego** policy fails the build in CI, and
a matching **Kyverno** ClusterPolicy rejects the object at admission. The OPA
policies carry unit tests with both allow and deny fixtures.

| Intent | OPA (`policies/opa`) | Kyverno (`policies/kyverno`) |
|--------|----------------------|------------------------------|
| No mutable / untagged images | `deny_latest_tag` | `require-signed-images` (digest pinning) |
| CPU + memory limits required | `require_resource_limits` | — |
| Run as non-root | `require_run_as_non_root` | `require-non-root` |
| No privileged / escalation | — | `disallow-privileged` |
| Recommended labels present | `require_labels` | `require-labels` |
| Only signed images | — | `require-signed-images` (keyless Cosign) |

## Getting Started

### Pre-commit Hooks

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

### Local Security Scan

```bash
# Policy validation + any installed scanners (full | quick | pr)
./scripts/security-scan.sh full
```

### Policies

```bash
# Unit-test the Rego policies
opa test policies/opa/

# Schema-validate the Kyverno policies
make kyverno

# Apply to a cluster (requires OPA Gatekeeper / Kyverno installed)
kubectl apply -f policies/kyverno/
```

## Compliance Mapping

The full control-to-tool matrix (SOC 2, PCI-DSS v4.0, HIPAA, NIST 800-53),
per-stage coverage, and suppression governance live in
[docs/compliance-mapping.md](docs/compliance-mapping.md).

## Validation

Every policy here is real and machine-checked. `make validate` runs the same
pipeline as CI (`.github/workflows/validate.yml`):

```bash
make validate     # opa fmt → opa test → kubeconform (Kyverno) → yamllint → actionlint
```

| Check | Tool | Scope |
|-------|------|-------|
| Rego format | `opa fmt --list` | all `policies/opa/*.rego` |
| Policy tests | `opa test` | 18 unit tests (allow + deny per policy) |
| Schema | `kubeconform -strict` | Kyverno ClusterPolicies (CRDs via CRDs-catalog) |
| Style | `yamllint` | all plain-YAML sources |
| Workflows | `actionlint` | `.github/workflows/*` |

The `security-pipeline.yml` workflow additionally re-runs `opa test` and the
Kyverno schema check as the **deploy gate** stage. Nothing is deployed to a live
cluster; correctness is proven by the tools above.
