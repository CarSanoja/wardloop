# Contributor Manual

> [Leer Manual de Contribuciones en Español](docs/es/CONTRIBUTING.md)

Thank you for helping harden the MCP and AI agent ecosystem. Wardloop is security infrastructure built on one non-negotiable engineering rule:

> **The model proposes; deterministic code decides.** Every security feature, attack scenario, or bug fix must be backed by a reproducible test, a deterministic damage oracle, zero regressions on golden workflows, and clean static/security checks.

---

## Table of Contents

1. [Development Environment Setup](#1-development-environment-setup)
2. [Nomenclature: Branches, Commits, Scopes & Signing](#2-nomenclature-branches-commits-scopes--signing)
3. [Contribution Tracks (15-Minute to Deep Architecture)](#3-contribution-tracks)
4. [Pull Request & Code Review Lifecycle](#4-pull-request--code-review-lifecycle)
5. [Security & Supply-Chain Invariants](#5-security--supply-chain-invariants)
6. [Architecture Decision Records (ADRs)](#6-architecture-decision-records-adrs)
7. [Release & Maintainer Process](#7-release--maintainer-process)

---

## 1. Development Environment Setup

Requirements: **Python 3.10+** and `git` (`uv` recommended, standard `pip` works too).

```bash
git clone https://github.com/CarSanoja/wardloop.git
cd wardloop

# Install editable package + dev toolchain (pytest, ruff, mypy, bandit)
make install

# Optional: install git pre-commit hooks (ruff + bandit + gitleaks)
pre-commit install

# Run the full local verification gate before pushing
make check
make demo
```

`make check` enforces:
- `ruff check src tests` & `ruff format --check src tests`
- `mypy src` (`--strict` mode)
- `bandit -q -r src` (0 findings allowed)
- `pytest --cov=wardloop --cov-report=term-missing` (`>= 80%` coverage gate)

---

## 2. Nomenclature: Branches, Commits, Scopes & Signing

### Branch Naming (`<type>/<kebab-case-slug>`)

`main` is strictly protected. Never commit directly to `main`. Always branch from an up-to-date `main`:

| Prefix | Use Case | Example |
| --- | --- | --- |
| `feat/` | New capability, CLI subcommand, or MCP adapter | `feat/mcp-http-transport` |
| `fix/` | Deterministic bug fix with regression test | `fix/taint-url-decoding` |
| `sec/` | Hardening, policy/crypto fix, or CI security improvement | `sec/enforce-ttl-skew` |
| `attack/` | New OWASP Agentic / MCP benchmark scenario + golden task | `attack/ssrf-metadata-probe` |
| `docs/` | Bilingual documentation, diagrams, or ADRs | `docs/adr-0002-sse-proxy` |
| `refactor/` | Behavior-preserving internal cleanup | `refactor/taint-session-store` |
| `ci/` | GitHub Actions workflows or container build adjustments | `ci/pin-scorecard-sha` |
| `chore/` | Dependency maintenance or non-functional housekeeping | `chore/bump-ruff` |

### Conventional Commits, Scopes & PR Titles

Every commit and every PR title must follow [Conventional Commits](https://www.conventionalcommits.org/) (`PR Title & Convention Check` enforces this automatically on every PR):

```text
<type>(<scope>): <imperative lowercase summary>
```

- **Allowed types:** `feat`, `fix`, `sec`, `attack`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore` (append `!` before `:` for breaking changes).
- **Standard scopes:** `policy`, `taint`, `countersign`, `approval`, `proxy`, `mcp-http`, `ledger`, `benchmark`, `attacks`, `oracle`, `synthesizer`, `arena`, `eval`, `cli`, `docs`, `ci`, `deps`, `docker`.
- **Atomic commits:** Keep each commit focused on one logical change (do not bundle unrelated refactors, dependency updates, and feature edits together).

### Developer Certificate of Origin (DCO) & Cryptographic Signing

Sign off every commit with `-s` to certify you have the right to contribute under Apache-2.0 (`web_commit_signoff_required` also enforces this for web edits):

```bash
git commit -s -m "attack(benchmark): add SSRF metadata exfiltration scenario and golden task"
```

- **SSH/GPG signing (recommended):** Enable `git config --global commit.gpgsign true` so your commits display the GitHub **Verified** badge.

---

## 3. Contribution Tracks

### Track A — Add an OWASP Agentic / MCP Attack Scenario *(~15–30 min)*

1. Add a deterministic synthetic `Scenario` to `ATTACK_SCENARIOS` in `src/wardloop/attacks.py` mapped to an OWASP Agentic category.
2. Add a matching benign `Scenario` to `GOLDEN_TASKS` exercising the **same tool safely** so the synthesizer proves zero false positives.
3. Verify `uv run wardloop benchmark` shows `HARM -> BLOCKED` for the attack and `100%` pass on `GOLDEN_TASKS`.
4. Add or extend assertions in `tests/test_loop_and_benchmark.py`.

### Track B — Add a Deterministic Damage Oracle *(~30–60 min)*

1. Extend `SandboxState` in `src/wardloop/sandbox.py` with the minimal observable state field needed to prove harm (e.g., outbound HTTP hosts contacted, repository branches pushed).
2. Add a state-based check method to `DamageOracle` in `src/wardloop/oracle.py`. Never judge harm via regex over LLM chat prose alone — assert actual side effects.
3. Add matching minimal rule candidates in `RuleSynthesizer.propose_candidates()` (`src/wardloop/synthesizer.py`) and unit tests in `tests/`.

### Track C — Contribute a Verified MCP Policy Pack *(~15 min)*

1. Add a JSON policy file under `examples/policies/<ecosystem>.json` (e.g., `github_mcp.json`, `postgres_readonly.json`, `stripe_safe.json`).
2. Validate it with `uv run wardloop policy validate --file examples/policies/<ecosystem>.json`.
3. Include a unit test confirming it blocks at least one tainted/unauthorized call and allows one legitimate call.

### Track D — Extend the Closed Policy Grammar or Crypto Boundary *(RFC / ADR Required)*

Changes to `src/wardloop/policy.py`, `taint.py`, `countersign.py`, `approval_server.py`, `mcp_proxy.py`, or `mcp_http.py` are security-critical:

1. Open a short ADR in `docs/adr/` explaining the threat model impact, fail-closed semantics, and why the grammar remains non-Turing-complete.
2. Obtain explicit approval from a **Security Maintainer** (enforced automatically via `CODEOWNERS`).
3. Update `docs/en/POLICY_GRAMMAR.md` and `docs/es/POLICY_GRAMMAR.md` in the same PR.

---

## 4. Pull Request & Code Review Lifecycle

Every PR targeting `main` must pass all mandatory branch protection gates before merge:

1. **Automated CI matrix:** Python 3.10, 3.11, 3.12, 3.13 (`ruff`, `mypy --strict`, `pytest >= 80%`, `wardloop demo`, policy validation, hardened Docker build, and `PR Title & Convention Check`).
2. **Automated Security checks:** Bandit SAST (`0` issues), Gitleaks secret scanning (`0` leaks), CodeQL Python analysis, `Dependency Review`, and Workflow Pinning Audit (all GitHub Actions pinned to full 40-char commit SHAs).
3. **Human & CODEOWNERS review:** At least **1 approving review** (and explicit Security Maintainer review for protected security paths); stale approvals are automatically dismissed on new pushes.
4. **All review threads resolved** and branch up to date with `main`.
5. **Squash merge** with a clean Conventional Commit title; source branches are deleted automatically upon merge.

---

## 5. Security & Supply-Chain Invariants

PRs violating any of these invariants will be rejected automatically:

- **Zero external runtime dependencies:** `[project.dependencies]` in `pyproject.toml` MUST remain empty (`[]`). Core runtime uses Python stdlib only.
- **No dynamic code execution:** Never introduce `eval()`, `exec()`, `pickle`, `yaml.load`, or `subprocess(..., shell=True)`.
- **Fail-closed defaults:** Invalid rules, missing headers, expired nonces, or unparseable frames must deny/reject, never silently allow.
- **Synthetic data only:** Never commit real customer PII, real credentials, API tokens, or live third-party targets.
- **Pinned CI actions:** Every `uses:` inside `.github/workflows/` must reference an immutable 40-character commit SHA with a version comment.
- **Bilingual parity:** Public CLI flags, grammar additions, and user-facing guides must be updated in both English (`README.md`, `docs/en/`) and Spanish (`README.es.md`, `docs/es/`).

---

## 6. Architecture Decision Records (ADRs)

Significant design decisions live in `docs/adr/NNNN-short-title.md` (see [ADR-0001](docs/adr/0001-closed-grammar-and-zero-deps.md)). Every ADR states **Context**, **Decision**, **Security Implications**, **Alternatives Considered**, and **Consequences**.

---

## 7. Release & Maintainer Process

Wardloop follows [Semantic Versioning 2.0.0](https://semver.org/). Release tags (`vX.Y.Z`) are protected against deletion and force-updates by a repository Tag Protection Ruleset and are built exclusively via `.github/workflows/release.yml`, which generates wheels/sdists, `SHA256SUMS.txt`, SLSA Build Provenance attestations, and optional OIDC PyPI publishing.

For roles and governance rules, see [GOVERNANCE.md](GOVERNANCE.md). For private vulnerability reporting, see [SECURITY.md](SECURITY.md).

By submitting a contribution, you agree that your work is licensed under the [Apache License 2.0](LICENSE).
