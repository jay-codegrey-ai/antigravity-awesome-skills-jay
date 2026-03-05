---
name: devsecops-pipeline
description: "Integrate SAST, DAST, dependency scanning, secret detection, container scanning, and compliance checks as automated security gates in CI/CD pipelines."
category: security
risk: safe
source: community
date_added: "2026-03-05"
---

# DevSecOps Pipeline

## Overview

A workflow for embedding security scanning into every stage of a CI/CD pipeline — from pre-commit hooks through deployment gates. Covers SAST (static analysis), DAST (dynamic testing), dependency vulnerability scanning, secret/credential detection, container image scanning, and infrastructure-as-code compliance checks. Includes ready-to-use configurations for GitHub Actions, GitLab CI, and Jenkins.

## When to Use This Skill

- Use when adding security scanning to an existing CI/CD pipeline
- Use when building a new pipeline and want security gates from day one
- Use when a security audit identified gaps in automated vulnerability detection
- Use when setting up shift-left security practices for a development team
- Use when determining which security tools to use for a specific tech stack

## How It Works

### Phase 1: Pipeline Stage Mapping

Security checks at each pipeline stage:

```
Pre-commit → Build → Test → Package → Deploy → Runtime
    │           │       │        │          │        │
    ▼           ▼       ▼        ▼          ▼        ▼
Secret     SAST     DAST    Container   IaC      Runtime
detection  linting  scan     image      compliance  monitoring
           Deps     API      scanning   check
           audit    tests
```

**Fail vs. Warn policy:**
- **FAIL (block merge/deploy):** Critical/High CVEs, hardcoded secrets, known malware in containers
- **WARN (alert, don't block):** Medium CVEs, code quality issues, outdated dependencies without CVEs
- **INFO (log only):** Low severity findings, informational best practice violations

### Phase 2: Secret Detection

Catch hardcoded credentials before they reach the repository.

```yaml
# .pre-commit-config.yaml — runs before every local commit
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.0
    hooks:
      - id: gitleaks

  - repo: https://github.com/trufflesecurity/trufflehog
    rev: v3.63.0
    hooks:
      - id: trufflehog
        entry: trufflehog git file://. --since-commit HEAD --only-verified --fail
```

```bash
# Install pre-commit hooks
pip install pre-commit
pre-commit install

# Scan entire repository history
gitleaks detect --source . --report-format json --report-path leaks.json
trufflehog git file://. --json > trufflehog_results.json
```

### Phase 3: SAST — Static Analysis

```yaml
# GitHub Actions — Semgrep SAST
# .github/workflows/sast.yml
name: SAST

on: [push, pull_request]

jobs:
  semgrep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: semgrep/semgrep-action@v1
        with:
          config: >-
            p/security-audit
            p/owasp-top-ten
            p/secrets
          auditResults: true
          generateSarif: true
      - uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: semgrep.sarif

  codeql:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/init@v2
        with:
          languages: javascript, python  # adjust to your stack
      - uses: github/codeql-action/autobuild@v2
      - uses: github/codeql-action/analyze@v2
```

**SAST tool selection by language:**
| Language | Primary Tool | Secondary Tool |
|---|---|---|
| JavaScript/TypeScript | Semgrep | ESLint security plugin |
| Python | Semgrep + Bandit | PyLint with security rules |
| Java | Semgrep + SpotBugs | SonarQube |
| Go | Semgrep + gosec | staticcheck |
| C/C++ | Semgrep + clang-tidy | Coverity |
| PHP | Semgrep + Psalm | phpcs |
| Ruby | Semgrep + Brakeman | — |

### Phase 4: Dependency Vulnerability Scanning

```yaml
# GitHub Actions — Dependency scanning
  snyk:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: snyk/actions/node@master  # or python, java, etc.
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
        with:
          args: --severity-threshold=high --fail-on=all

  # Alternative: OWASP Dependency-Check
  dependency-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dependency-check/Dependency-Check_Action@main
        with:
          project: 'MyApp'
          path: '.'
          format: 'HTML'
          args: '--failOnCVSS 7 --enableRetired'
```

```bash
# npm
npm audit --audit-level=high
npx snyk test

# Python
pip-audit --requirement requirements.txt --vulnerability-service osv
safety check -r requirements.txt

# Java (Maven)
mvn org.owasp:dependency-check-maven:check -DfailBuildOnCVSS=7

# Go
govulncheck ./...
```

### Phase 5: Container Image Scanning

```yaml
# GitHub Actions — Container scanning with Trivy
  trivy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build image
        run: docker build -t myapp:${{ github.sha }} .
      - name: Scan image
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: 'myapp:${{ github.sha }}'
          format: 'sarif'
          output: 'trivy-results.sarif'
          severity: 'CRITICAL,HIGH'
          exit-code: '1'           # Fail on findings
      - uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: 'trivy-results.sarif'
```

**Dockerfile hardening checklist:**
```dockerfile
# ✅ Use minimal base image
FROM gcr.io/distroless/nodejs:18  # or alpine

# ✅ Run as non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
USER appuser

# ✅ No SUID binaries — add to trivy scan check
# ✅ Read-only filesystem (set in K8s SecurityContext)
# ✅ No secrets in ENV or ARG — use secrets manager at runtime
# ❌ Don't: FROM ubuntu:latest + apt-get without pinned versions
```

### Phase 6: Infrastructure as Code (IaC) Security

```yaml
# GitHub Actions — IaC scanning with Checkov
  checkov:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: bridgecrewio/checkov-action@master
        with:
          directory: terraform/
          framework: terraform
          output_format: cli,sarif
          output_file_path: console,checkov.sarif
          soft_fail: false          # Fail on findings
          check: CKV_AWS_*          # AWS-specific checks
```

```bash
# Terraform
checkov -d ./terraform --framework terraform --check CKV_AWS_*

# Kubernetes manifests
checkov -d ./k8s --framework kubernetes

# CloudFormation
cfn-lint template.yaml  # AWS CloudFormation Linter
checkov -f template.yaml --framework cloudformation

# Helm charts
checkov -d ./helm --framework helm
```

### Phase 7: DAST — Dynamic Application Security Testing

```yaml
# GitHub Actions — OWASP ZAP DAST (requires running app)
  zap-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Start application
        run: docker-compose up -d
      - name: ZAP Baseline Scan
        uses: zaproxy/action-baseline@v0.9.0
        with:
          target: 'http://localhost:3000'
          rules_file_name: '.zap/rules.tsv'
          cmd_options: '-I'         # Don't fail on warnings
      - name: ZAP Full Scan
        uses: zaproxy/action-full-scan@v0.9.0
        with:
          target: 'http://localhost:3000'
          fail_action: false        # Don't block CI — report only
```

### Phase 8: Complete Pipeline Example

```yaml
# .github/workflows/security.yml — Consolidated security pipeline
name: Security Pipeline

on:
  push:
    branches: [main, develop]
  pull_request:

jobs:
  # Gate 1: Secrets (always runs, fastest)
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

  # Gate 2: SAST (runs in parallel with deps)
  sast:
    needs: secrets
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: semgrep/semgrep-action@v1
        with:
          config: p/owasp-top-ten p/security-audit

  # Gate 3: Dependencies (runs in parallel with SAST)
  deps:
    needs: secrets
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Audit dependencies
        run: npm audit --audit-level=high

  # Gate 4: Container + IaC (after build)
  container-iac:
    needs: [sast, deps]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker build -t app:test .
      - uses: aquasecurity/trivy-action@master
        with:
          image-ref: 'app:test'
          exit-code: '1'
          severity: 'CRITICAL,HIGH'
      - uses: bridgecrewio/checkov-action@master
        with:
          directory: terraform/

  # Gate 5: DAST (staging deploy only)
  dast:
    needs: container-iac
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - run: docker-compose -f docker-compose.staging.yml up -d
      - uses: zaproxy/action-baseline@v0.9.0
        with:
          target: 'http://localhost:3000'
```

### GitLab CI Equivalent

```yaml
# .gitlab-ci.yml
stages:
  - secret-scan
  - sast
  - test
  - container-scan
  - dast

include:
  - template: Security/SAST.gitlab-ci.yml
  - template: Security/Secret-Detection.gitlab-ci.yml
  - template: Security/Dependency-Scanning.gitlab-ci.yml
  - template: Security/Container-Scanning.gitlab-ci.yml
  - template: DAST.gitlab-ci.yml

variables:
  SAST_EXCLUDED_PATHS: "spec, test, tests, tmp"
  DS_EXCLUDED_PATHS: "spec/**"
  DAST_WEBSITE: https://staging.example.com
```

## Best Practices

- ✅ Run secret scanning on every commit — secrets are the highest-impact, fastest-to-exploit finding
- ✅ Fail fast: put the fastest checks (secret scan) first in the pipeline
- ✅ Separate security findings in dedicated SARIF uploads so they appear in GitHub Security tab
- ✅ Set different severity thresholds per environment (block on Critical/High for prod, warn for dev)
- ✅ Pin all tool versions to avoid supply chain risk from updated scanner images
- ❌ Don't run full DAST on every commit — target staging/nightly builds to avoid slow feedback
- ❌ Don't ignore findings without documented exceptions — treat them like tech debt
- ❌ Don't store scan results with plaintext secrets in CI artifacts
- ❌ Don't block on license compliance warnings mixed with security findings — keep them separate

## Common Pitfalls

- **Problem:** SAST generates too many false positives and developers ignore alerts
  **Solution:** Use Semgrep's `p/security-audit` ruleset and tune with `.semgrepignore`; prioritize findings by severity and filter by confidence level

- **Problem:** Container scan fails on base image CVEs you can't fix
  **Solution:** Add a `.trivyignore` file for accepted risks with documented justification and expiry dates

- **Problem:** Dependency scanner breaks because lock file is out of date
  **Solution:** Add a pre-check step to validate lock file freshness; enforce lock file commits in CI

## Limitations

- DAST requires a running application; it's not suitable for pre-merge checks in most setups
- IaC scanning checks for known misconfigurations but can't validate business logic or custom policies without custom rules
- These checks complement (not replace) security code reviews and penetration tests

## Related Skills

- `@find-bugs` — Manual code security review to complement SAST
- `@security-scanning-security-sast` — SAST-specific deep dive
- `@k8s-security-policies` — Kubernetes security policies aligned with container scanning results
- `@dependency-management-deps-audit` — Deeper dependency management workflow
