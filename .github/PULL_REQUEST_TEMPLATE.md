## Summary

Describe the security improvement, new attack scenario, oracle, or runtime fix.

## Verification Evidence

- [ ] `make check` (`ruff`, `mypy --strict`, `bandit`, `pytest`) passes locally
- [ ] New or modified security logic includes a deterministic reproduction test
- [ ] Golden legitimate task suite remains 100% green (`0` false positives)
- [ ] Documentation updated in both English (`docs/en/`) and Spanish (`docs/es/`) if public behavior changed
- [ ] No real secrets, PII, or live third-party endpoints included (synthetic fixtures only)

## Threat / Regression Notes

Explain what fails closed if an unexpected input arrives and whether any existing rule or MCP transport contract changes.
