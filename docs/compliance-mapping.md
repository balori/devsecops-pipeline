# Compliance Mapping

How each pipeline control maps to the frameworks this program is audited
against. Use it as the evidence index during a SOC 2 Type II, PCI-DSS, or HIPAA
assessment: every row names the enforcing tool and where its output lives.

Frameworks referenced:

- **SOC 2** — Trust Services Criteria (2017, rev. 2022)
- **PCI-DSS** — v4.0
- **HIPAA** — 45 CFR Part 164, Security Rule
- **NIST SP 800-53** — Rev. 5 (control family cross-reference)

## Control-to-tool matrix

| Control domain | SOC 2 | PCI-DSS v4.0 | HIPAA | NIST 800-53 | Enforcing tools | Evidence artifact |
|----------------|-------|--------------|-------|-------------|-----------------|-------------------|
| Access control | CC6.1, CC6.3 | 7.1, 7.2 | 164.312(a)(1) | AC-3, AC-6 | OPA, Kyverno, IAM, RBAC | Admission audit logs; `policies/` |
| Least privilege (workloads) | CC6.1 | 7.2.1 | 164.312(a)(1) | AC-6 | Kyverno `disallow-privileged`, OPA `require_run_as_non_root` | Policy reports |
| Audit logging | CC7.2 | 10.1, 10.2 | 164.312(b) | AU-2, AU-12 | Falco, CloudTrail, Azure Monitor | SIEM index |
| Vulnerability management | CC7.1 | 6.3.1, 11.3 | 164.308(a)(1)(ii)(B) | RA-5, SI-2 | Trivy, Snyk, SonarQube, Grype | SARIF in code scanning; `configs/.trivyignore` |
| Secure configuration | CC6.1, CC7.1 | 2.2 | 164.312(c)(1) | CM-6, CM-7 | Checkov, tfsec, Trivy misconfig | SARIF; `configs/.checkov.yaml` |
| Secret management | CC6.1 | 3.5, 8.3.1 | 164.312(a)(2)(iv) | IA-5, SC-12 | gitleaks, TruffleHog, detect-secrets | Pre-commit + CI logs; `.secrets.baseline` |
| Encryption in transit/at rest | CC6.1, CC6.7 | 3.4, 4.2 | 164.312(e)(1) | SC-8, SC-13, SC-28 | KMS, Key Vault, TLS policy | Cloud config export |
| Software supply chain | CC7.1, CC8.1 | 6.3.2 | 164.308(a)(1) | SA-11, SR-3, SR-4 | Cosign (keyless), Syft SBOM, Kyverno `verifyImages` | SBOM attestations; Rekor entries |
| Change management | CC8.1 | 6.5 | 164.308(a)(1)(ii)(D) | CM-3, SA-10 | Pre-commit gate, PR review, CI required checks | Git history; branch protection |
| Runtime threat detection | CC7.2, CC7.3 | 11.5 | 164.312(b) | SI-4 | Falco, GuardDuty, Defender for Cloud | Alert stream |
| Application security testing | CC7.1 | 6.2.3, 6.2.4 | 164.308(a)(8) | SA-11 | Semgrep, SonarQube (SAST), OWASP ZAP (DAST) | SARIF; ZAP report |

## Pipeline stage → control coverage

| Stage | Primary tools | Controls satisfied |
|-------|---------------|--------------------|
| Pre-commit | gitleaks, TruffleHog, detect-secrets | Secret management, change management |
| SAST | Semgrep, SonarQube | Application security testing, secure configuration |
| SCA | Snyk, OWASP Dependency-Check | Vulnerability management, supply chain |
| Container scan | Trivy, Dockle | Vulnerability management, secure configuration |
| IaC scan | Checkov, tfsec | Secure configuration, least privilege |
| Registry scan | ECR scanning, ACR Defender | Vulnerability management (continuous) |
| Deploy gate | OPA, Kyverno | Access control, least privilege, supply chain |
| DAST | OWASP ZAP | Application security testing |
| Runtime | Falco, GuardDuty, Defender | Runtime threat detection, audit logging |

## Policy-to-control detail

The admission policies in `policies/` are the machine-enforced expression of
several controls above. Each OPA policy has a matching Kyverno policy so the
same intent is enforced both in CI (fail the build) and at admission (reject the
object).

| Intent | OPA policy | Kyverno policy | Controls |
|--------|-----------|----------------|----------|
| No mutable image tags | `deny_latest_tag` | `require-signed-images` (digest pinning) | CM-3, SR-4 |
| Resource limits present | `require_resource_limits` | — (LimitRange enforced separately) | SC-6 |
| Run as non-root | `require_run_as_non_root` | `require-non-root` | AC-6, CM-7 |
| No privileged / escalation | (covered at runtime by Falco) | `disallow-privileged` | AC-6 |
| Required labels present | `require_labels` | `require-labels` | CM-8 |
| Only signed images | (verified at admission) | `require-signed-images` | SA-11, SR-3, SR-4 |

## Suppression governance

Any accepted risk (a `configs/.trivyignore` entry, a Checkov `skip-check`, or a
Semgrep `nosemgrep`) MUST carry an owner, a justification, and an expiry date.
Suppressions are reviewed quarterly; expired entries fail the pipeline until
re-justified or removed.
