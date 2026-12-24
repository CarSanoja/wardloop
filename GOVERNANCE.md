# Project Governance

> [Leer en Español](docs/es/GOVERNANCE.md)

This document defines how Wardloop is governed, how technical and security decisions are made, and how contributors earn maintainer responsibility.

## Principles

1. **Evidence over authority:** Technical decisions follow reproducible evidence, threat models, and deterministic benchmarks — not rank or popularity.
2. **Security-first defaults:** When ergonomics conflict with fail-closed security invariants, security wins unless a documented ADR establishes an explicit opt-in boundary.
3. **Open participation:** Anyone may propose attack scenarios, oracles, policy packs, or code changes under Apache-2.0.

## Roles & Permissions

| Role | Responsibilities | Repository Permissions |
| --- | --- | --- |
| **Contributor** | Opens issues, attack scenarios, bug fixes, docs, and PRs following [CONTRIBUTING.md](CONTRIBUTING.md). | Public read / fork PRs |
| **Triage Reviewer** | Labels issues, validates minimal reproductions, reviews benchmark PRs and docs. | Triage |
| **Maintainer** | Reviews & merges standard PRs, cuts releases, maintains CI and roadmap alignment. | Write + PR approval |
| **Security Maintainer** | Owns `SECURITY.md`, `.github/`, `policy.py`, `taint.py`, `countersign.py`, `approval_server.py`, `mcp_proxy.py`, `mcp_http.py`, and handles private vulnerability disclosures. | Admin / CODEOWNERS security gate |

Active maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md).

## Decision-Making Process

- **Routine fixes, tests, docs, and benchmark additions:** Lazy consensus — 1 Maintainer approval + all required CI and Security checks green.
- **Security-critical changes** (closed policy grammar, cryptographic countersignatures, MCP transport boundary, CI/CD workflows): Require an ADR in `docs/adr/`, explicit Security Maintainer review via `CODEOWNERS`, and zero regressions.
- **Breaking changes:** Require a major/minor SemVer bump, deprecation notice in `CHANGELOG.md`, and migration instructions in both English and Spanish.

## Becoming a Maintainer

Contributors who demonstrate consistent engineering rigor across **5+ merged PRs** (including tests, documentation, and constructive code reviews) may be nominated by an existing Maintainer and added by consensus of active Maintainers.

## Succession & Continuity

If a Maintainer becomes inactive for 6+ months without notice, they transition to **Emeritus** status (preserving credit in `MAINTAINERS.md` while revoking write credentials in accordance with least privilege).
