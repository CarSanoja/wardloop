# Contributing to Wardloop

> [Leer en Español](docs/es/CONTRIBUTING.md)

Thank you for helping harden the AI agent ecosystem. Wardloop follows one core rule:

> **The model proposes; deterministic code decides.** Every security claim must be backed by a reproducible test, a deterministic damage oracle, and zero regressions on legitimate workflows.

## 15-Minute Contribution Paths

You do not need to rewrite the core engine to make a high-impact contribution:

1. **Add an OWASP Agentic / MCP Attack Scenario:** Add a reproducible synthetic attack to `src/wardloop/attacks.py` together with a matching benign golden task that proves defenses do not break legitimate workflows.
2. **Add a Deterministic Damage Oracle:** Extend `src/wardloop/oracle.py` with state-based assertions for a new harm class (e.g., SSRF, unauthorized repo push, privilege escalation).
3. **Add an Example Policy Pack:** Contribute a validated JSON policy file in `examples/policies/` for popular MCP ecosystems (GitHub, Postgres, Slack, Stripe, filesystem).
4. **Improve Taint Extraction:** Add deterministic decoders or entity normalizers in `src/wardloop/taint.py` (e.g., URL-encoding, hex-encoding, JSON-string escaping) with unit tests.

## Local Development Setup

```bash
git clone https://github.com/CarSanoja/wardloop.git
cd wardloop
make install
make check
```

`make check` runs:
- `ruff check` and `ruff format --check`
- `mypy src` (strict mode)
- `bandit -q -r src`
- `pytest --cov=wardloop`

## Engineering Guidelines

- **Zero runtime dependencies:** Do not add third-party packages to `[project.dependencies]` in `pyproject.toml`. Standard library only in `src/wardloop/`.
- **Fail-closed defaults:** Reject unknown syntax, malformed inputs, or missing signatures instead of silently permitting them.
- **Synthetic fixtures only:** Never commit real credentials, production logs, or third-party user data.
- **Bilingual docs:** Keep `README.md` / `docs/en/` and `README.es.md` / `docs/es/` aligned when changing CLI commands or grammar rules.

## License

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
